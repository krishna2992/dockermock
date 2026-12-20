"""
`dockermock compose` - run multi-container applications from a compose file.

Supports a practical subset of the Docker Compose file format:

  top level : name, services, networks, volumes
  service   : image, build (string or {context, dockerfile}), container_name,
              command, entrypoint, environment, env_file, ports, volumes,
              working_dir, user, restart, networks, network_mode: host,
              depends_on

Variables like ${VAR} and ${VAR:-default} are substituted from the shell
environment and from a `.env` file next to the compose file.

Resource naming (per project):
  containers : <project>-<service>     (or `container_name`)
  networks   : <project>_<network>     (shortened to fit FreeBSD's 15 char
                                        interface name limit)
  volumes    : <project>_<volume>
Every service is reachable from the others by its service name.
"""

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time

import requests as r
from requests.exceptions import ConnectionError

DEFAULT_FILES = ("compose.yaml", "compose.yml",
                 "docker-compose.yaml", "docker-compose.yml",
                 "dockermock-compose.yaml", "dockermock-compose.yml")
IFNAME_MAX = 15                      # IFNAMSIZ (16) minus the NUL byte
BIN_DIR = os.path.dirname(os.path.realpath(__file__))
REPO_ROOT = os.path.dirname(BIN_DIR)


class ComposeError(Exception):
    pass


# --------------------------------------------------------------------------
# Loading / normalising the compose file
# --------------------------------------------------------------------------

def find_compose_file(path=None):
    if path:
        if not os.path.isfile(path):
            raise ComposeError(f"Compose file not found: {path}")
        return os.path.abspath(path)
    for name in DEFAULT_FILES:
        if os.path.isfile(name):
            return os.path.abspath(name)
    raise ComposeError(
        "No compose file found in the current directory "
        f"(looked for {', '.join(DEFAULT_FILES)}). Use -f to specify one.")


def read_env_file(path):
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.startswith('export '):
                line = line[len('export '):]
            if '=' not in line:
                env[line] = os.environ.get(line, '')
                continue
            key, value = line.split('=', 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
                value = value[1:-1]
            env[key.strip()] = value
    return env


_VAR_RE = re.compile(r'\$(?:\$|\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))')


def interpolate(text, variables):
    def repl(m):
        if m.group(0) == '$$':
            return '$'
        name = m.group(1) or m.group(4)
        op, arg = m.group(2), m.group(3)
        value = variables.get(name)
        unset_or_empty = value is None or (op and op.startswith(':') and value == '')
        if op and op.endswith('-') and unset_or_empty:
            return arg
        if op and op.endswith('?') and unset_or_empty:
            raise ComposeError(f"Required variable {name!r} is not set: {arg}")
        return value if value is not None else ''
    return _VAR_RE.sub(repl, text)


def parse_document(text, path):
    if path.endswith('.json'):
        return json.loads(text)
    try:
        import yaml
    except ImportError:
        raise ComposeError("PyYAML is required to read compose files "
                           "(pip install pyyaml, or pkg install py3xx-pyyaml)")
    return yaml.safe_load(text)


def sanitize_project_name(name):
    name = re.sub(r'[^a-z0-9_-]', '', name.lower())
    if not name:
        raise ComposeError("Project name is empty after sanitising; use -p")
    return name


def load_project(file_arg=None, project_arg=None):
    path = find_compose_file(file_arg)
    project_dir = os.path.dirname(path)

    variables = {}
    dotenv = os.path.join(project_dir, '.env')
    if os.path.isfile(dotenv):
        variables.update(read_env_file(dotenv))
    variables.update(os.environ)          # shell environment wins

    with open(path) as f:
        raw = f.read()
    doc = parse_document(interpolate(raw, variables), path) or {}
    if not isinstance(doc, dict) or not isinstance(doc.get('services'), dict) or not doc['services']:
        raise ComposeError(f"{path}: no services defined")

    name = (project_arg or os.environ.get('COMPOSE_PROJECT_NAME')
            or doc.get('name') or os.path.basename(project_dir))
    project = Project(sanitize_project_name(name), project_dir, path)
    project.load(doc)
    return project


def as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def as_command(value):
    if value is None:
        return None
    if isinstance(value, str):
        return shlex.split(value)
    return [str(v) for v in value]


def normalize_env(value):
    env = {}
    if isinstance(value, dict):
        for k, v in value.items():
            env[str(k)] = '' if v is None else str(v)
    else:
        for item in as_list(value):
            item = str(item)
            if '=' in item:
                k, v = item.split('=', 1)
                env[k] = v
            elif item in os.environ:
                env[item] = os.environ[item]
    return env


def short_ifname(name):
    """Network names become bridge interface names, which FreeBSD caps at 15 chars."""
    if len(name) <= IFNAME_MAX:
        return name
    digest = hashlib.sha1(name.encode()).hexdigest()[:5]
    return name[:IFNAME_MAX - len(digest) - 1] + '_' + digest


class Project:
    def __init__(self, name, directory, path):
        self.name = name
        self.dir = directory
        self.path = path
        self.services = {}     # service name -> normalised dict
        self.networks = {}     # compose key -> {'name', 'external'}
        self.volumes = {}      # compose key -> {'name', 'external'}

    # -- naming ---------------------------------------------------------
    def network_name(self, key):
        net = self.networks.get(key)
        if net is None:
            raise ComposeError(f"Network {key!r} is not defined under top-level 'networks'")
        return net['name']

    def volume_name(self, key):
        vol = self.volumes.get(key)
        return vol['name'] if vol else f"{self.name}_{key}"

    # -- parsing --------------------------------------------------------
    def load(self, doc):
        for key, cfg in (doc.get('networks') or {}).items():
            cfg = cfg or {}
            external = bool(cfg.get('external'))
            name = cfg.get('name') or (key if external else f"{self.name}_{key}")
            if not external:
                name = short_ifname(name)
            self.networks[key] = {'name': name, 'external': external,
                                  'subnet': self._subnet(cfg)}

        for key, cfg in (doc.get('volumes') or {}).items():
            cfg = cfg or {}
            external = bool(cfg.get('external'))
            name = cfg.get('name') or (key if external else f"{self.name}_{key}")
            self.volumes[key] = {'name': name, 'external': external}

        for name, cfg in doc['services'].items():
            self.services[name] = self._load_service(name, cfg or {})

        for name, svc in self.services.items():
            for dep in svc['depends_on']:
                if dep not in self.services:
                    raise ComposeError(f"Service {name!r} depends on undefined service {dep!r}")

    @staticmethod
    def _subnet(cfg):
        for pool in ((cfg.get('ipam') or {}).get('config') or []):
            if pool.get('subnet'):
                return pool['subnet']
        return None

    def _abs(self, path):
        return os.path.normpath(os.path.join(self.dir, os.path.expanduser(path)))

    def _load_service(self, name, cfg):
        svc = {'name': name}

        build = cfg.get('build')
        if build is not None:
            if isinstance(build, str):
                build = {'context': build}
            context = self._abs(build.get('context', '.'))
            svc['build'] = {
                'context': context,
                'dockerfile': os.path.join(context, build.get('dockerfile', 'Dockerfile')),
            }
        else:
            svc['build'] = None

        image = cfg.get('image') or (f"{self.name}-{name}" if svc['build'] else None)
        if not image:
            raise ComposeError(f"Service {name!r} needs either 'image' or 'build'")
        if ':' not in image.rsplit('/', 1)[-1]:
            image += ':latest'
        svc['image'] = image

        svc['container_name'] = cfg.get('container_name') or f"{self.name}-{name}"
        svc['command'] = as_command(cfg.get('command'))
        svc['entrypoint'] = as_command(cfg.get('entrypoint'))
        svc['working_dir'] = cfg.get('working_dir')
        svc['user'] = str(cfg['user']) if cfg.get('user') is not None else None
        svc['restart'] = str(cfg.get('restart', 'no'))

        env = {}
        for f in as_list(cfg.get('env_file')):
            f = f['path'] if isinstance(f, dict) else f
            env.update(read_env_file(self._abs(f)))
        env.update(normalize_env(cfg.get('environment')))
        svc['environment'] = env

        deps = cfg.get('depends_on') or []
        svc['depends_on'] = list(deps.keys()) if isinstance(deps, dict) else list(deps)

        if cfg.get('network_mode') == 'host':
            svc['networks'] = ['host']
            if cfg.get('ports'):
                print(f"warning: {name}: 'ports' are ignored with network_mode: host", file=sys.stderr)
            svc['ports'] = []
        else:
            if cfg.get('network_mode'):
                raise ComposeError(f"{name}: unsupported network_mode {cfg['network_mode']!r}")
            nets = cfg.get('networks')
            keys = list(nets.keys()) if isinstance(nets, dict) else as_list(nets)
            if not keys:
                keys = ['default']
                if 'default' not in self.networks:
                    self.networks['default'] = {
                        'name': short_ifname(f"{self.name}_default"),
                        'external': False, 'subnet': None}
            svc['networks'] = [self.network_name(k) for k in keys]
            svc['ports'] = [self._port(name, p) for p in as_list(cfg.get('ports'))]
            svc['ports'] = [p for p in svc['ports'] if p]

        svc['mounts'] = {}
        for v in as_list(cfg.get('volumes')):
            key, mount = self._mount(name, v)
            svc['mounts'][key] = mount
        return svc

    def _port(self, service, spec):
        if isinstance(spec, dict):
            host, target = spec.get('published'), spec.get('target')
            proto = spec.get('protocol', 'tcp')
        else:
            spec = str(spec)
            proto = 'tcp'
            if '/' in spec:
                spec, proto = spec.rsplit('/', 1)
            parts = spec.split(':')
            if len(parts) == 1:
                print(f"warning: {service}: port {spec!r} has no host port, skipping", file=sys.stderr)
                return None
            if len(parts) == 3:
                print(f"warning: {service}: host IP in {spec!r} is not supported, binding all addresses",
                      file=sys.stderr)
            host, target = parts[-2], parts[-1]
        if proto not in ('tcp', 'udp'):
            raise ComposeError(f"{service}: unsupported protocol {proto!r}")
        if '-' in str(host) or '-' in str(target):
            raise ComposeError(f"{service}: port ranges are not supported ({spec!r})")
        return {'host': int(host), 'container': int(target), 'proto': proto}

    def _mount(self, service, spec):
        readonly = False
        if isinstance(spec, dict):
            source, target = spec.get('source'), spec.get('target')
            readonly = bool(spec.get('read_only'))
            kind = spec.get('type', 'volume')
        else:
            parts = str(spec).split(':')
            if len(parts) < 2:
                raise ComposeError(f"{service}: anonymous volume {spec!r} is not supported, "
                                   "use source:target")
            source, target = parts[0], parts[1]
            if len(parts) > 2:
                if parts[2] not in ('ro', 'rw', ''):
                    raise ComposeError(f"{service}: invalid mount flag {parts[2]!r} in {spec!r}")
                readonly = parts[2] == 'ro'
            kind = 'bind' if source.startswith(('/', '.', '~')) or '/' in source else 'volume'

        if not source or not target:
            raise ComposeError(f"{service}: volume {spec!r} needs a source and a target")
        if kind == 'bind':
            key = self._abs(source)
        elif kind == 'volume':
            if source not in self.volumes:
                # Docker requires top-level declaration; be lenient and declare it.
                self.volumes[source] = {'name': f"{self.name}_{source}", 'external': False}
            key = self.volume_name(source)
        else:
            raise ComposeError(f"{service}: unsupported mount type {kind!r}")
        # The daemon's mount format is {host source: {type, source: <container path>, readonly}}
        return key, {'type': kind, 'source': target, 'readonly': readonly}

    # -- ordering -------------------------------------------------------
    def ordered(self, selected=None):
        """Services in dependency order. `selected` pulls in their dependencies too."""
        if selected:
            for s in selected:
                if s not in self.services:
                    raise ComposeError(f"No such service: {s}")
        order, state = [], {}

        def visit(name, chain):
            if state.get(name) == 'done':
                return
            if state.get(name) == 'visiting':
                raise ComposeError("Dependency cycle: " + ' -> '.join(chain + [name]))
            state[name] = 'visiting'
            for dep in self.services[name]['depends_on']:
                visit(dep, chain + [name])
            state[name] = 'done'
            order.append(name)

        for name in (selected or self.services):
            visit(name, [])
        return order

    def to_dict(self):
        return {'name': self.name, 'file': self.path,
                'networks': self.networks, 'volumes': self.volumes,
                'services': self.services}


# --------------------------------------------------------------------------
# Talking to the daemon
# --------------------------------------------------------------------------

class Client:
    def __init__(self, base):
        self.base = base

    def _req(self, method, path, **kw):
        try:
            return r.request(method, f"{self.base}{path}", **kw)
        except ConnectionError:
            raise ComposeError("Unable to connect to the dockermock daemon. Is the service running?")

    @staticmethod
    def _err(res):
        try:
            return res.json().get('error', res.text)
        except ValueError:
            return res.text

    def container(self, name):
        res = self._req('GET', f'/api/container/{name}')
        return res.json() if res.status_code == 200 else None

    def project_containers(self, project):
        res = self._req('GET', '/api/container', params={'project': project})
        return [c for c in res.json() if c.get('project') == project]

    def networks(self):
        return {n['name'] for n in self._req('GET', '/api/networks').json()}

    def create_network(self, name, subnet=None):
        body = {'name': name}
        if subnet:
            body['subnet'] = subnet
        res = self._req('POST', '/api/networks', json=body)
        if res.status_code >= 400:
            raise ComposeError(f"Failed to create network {name!r}: {self._err(res)}")

    def start_network(self, name):
        if name == 'host':
            return
        res = self._req('POST', f'/api/networks/{name}/start')
        if res.status_code >= 400:
            raise ComposeError(f"Failed to start network {name!r}: {self._err(res)}")

    def volumes(self):
        return {v['name'] for v in self._req('GET', '/api/volumes').json()}

    def create_volume(self, name):
        res = self._req('POST', '/api/volumes', json={'name': name})
        if res.status_code >= 400:
            raise ComposeError(f"Failed to create volume {name!r}: {self._err(res)}")

    def image_exists(self, image):
        return self._req('GET', f'/api/images/{image}').status_code == 200

    def create_container(self, body):
        res = self._req('POST', '/api/containers', json=body)
        if res.status_code != 201:
            raise ComposeError(f"Failed to create {body['name']!r}: {self._err(res)}")

    def start(self, name):
        res = self._req('POST', f'/api/container/{name}/start')
        status = res.json().get('status') if res.ok else None
        if status != 'running':
            raise ComposeError(f"Failed to start {name!r}: {status or self._err(res)}")

    def stop(self, name):
        self._req('POST', f'/api/container/{name}/stop')

    def remove(self, name):
        res = self._req('DELETE', f'/api/container/{name}/delete')
        if res.status_code != 204:
            raise ComposeError(f"Failed to remove {name!r}: {self._err(res)}")


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def step(msg):
    print(f" ✔ {msg}")


def build_service(svc):
    b = svc['build']
    if not os.path.isfile(b['dockerfile']):
        raise ComposeError(f"{svc['name']}: Dockerfile not found: {b['dockerfile']}")
    print(f" • Building {svc['name']} ({svc['image']})")
    # image_builder resolves COPY sources relative to its cwd, so run it from the context.
    cmd = [sys.executable, os.path.join(BIN_DIR, 'image_builder'),
           '-t', svc['image'], b['dockerfile']]
    if subprocess.run(cmd, cwd=b['context']).returncode != 0:
        raise ComposeError(f"Build failed for service {svc['name']!r}")


def ensure_infra(project, client, services):
    used_nets = {n for s in services for n in project.services[s]['networks'] if n != 'host'}
    existing = client.networks()
    for key, net in project.networks.items():
        if net['name'] not in used_nets:
            continue
        if net['name'] in existing:
            continue
        if net['external']:
            raise ComposeError(f"External network {net['name']!r} does not exist")
        client.create_network(net['name'], net.get('subnet'))
        step(f"Network {net['name']} created")

    used_vols = {k for s in services for k, m in project.services[s]['mounts'].items()
                 if m['type'] == 'volume'}
    existing = client.volumes()
    for key, vol in project.volumes.items():
        if vol['name'] not in used_vols or vol['name'] in existing:
            continue
        if vol['external']:
            raise ComposeError(f"External volume {vol['name']!r} does not exist")
        client.create_volume(vol['name'])
        step(f"Volume {vol['name']} created")


def container_body(project, svc):
    body = {
        'name': svc['container_name'],
        'image': svc['image'],
        'env': svc['environment'],
        'networks': svc['networks'],
        'ports': svc['ports'],
        'mounts': svc['mounts'],
        'restart': svc['restart'],
        'rm': False,
        'project': project.name,
        'service': svc['name'],
    }
    for src, dst in (('command', 'command'), ('entrypoint', 'entrypoint'),
                     ('working_dir', 'workingDir'), ('user', 'user')):
        if svc[src]:
            body[dst] = svc[src]
    return body


def cmd_up(project, client, args):
    services = project.ordered(args.services)

    for name in services:
        svc = project.services[name]
        if svc['build'] and (args.build or not client.image_exists(svc['image'])):
            build_service(svc)
        elif not client.image_exists(svc['image']):
            raise ComposeError(f"{name}: image {svc['image']!r} not found"
                               + ("" if svc['build'] else " (add a 'build' section or build it first)"))

    ensure_infra(project, client, services)

    for name in services:
        svc = project.services[name]
        cname = svc['container_name']
        existing = client.container(cname)
        if existing and existing.get('project') not in (None, project.name):
            raise ComposeError(f"Container {cname!r} already exists and belongs to "
                               f"project {existing.get('project')!r}")
        if existing and args.force_recreate:
            if existing.get('status') == 'running':
                client.stop(cname)
            client.remove(cname)
            step(f"Container {cname} removed")
            existing = None
        if not existing:
            client.create_container(container_body(project, svc))
            step(f"Container {cname} created")
        elif existing.get('status') == 'running':
            step(f"Container {cname} running")
            continue
        for net in svc['networks']:
            client.start_network(net)
        client.start(cname)
        step(f"Container {cname} started")


def known_containers(project, client, selected=None):
    """(service, container name) pairs in dependency order, including orphans
    left behind by services that were removed from the compose file."""
    names = [(s, project.services[s]['container_name']) for s in project.ordered(selected)]
    if not selected:
        seen = {c for _, c in names}
        for c in client.project_containers(project.name):
            if c['name'] not in seen:
                names.append((c.get('service') or '?', c['name']))
    return names


def cmd_down(project, client, args):
    for service, cname in reversed(known_containers(project, client)):
        cont = client.container(cname)
        if not cont:
            continue
        if cont.get('status') == 'running':
            client.stop(cname)
            step(f"Container {cname} stopped")
        client.remove(cname)
        step(f"Container {cname} removed")
    if args.volumes:
        print("note: the daemon has no volume removal API yet; volumes were kept", file=sys.stderr)


def cmd_start(project, client, args):
    for service, cname in known_containers(project, client, args.services):
        cont = client.container(cname)
        if not cont:
            print(f"warning: {cname} has not been created; run `compose up`", file=sys.stderr)
            continue
        if cont.get('status') == 'running':
            continue
        for net in cont.get('networks', []):
            if net.get('driver') != 'host':
                client.start_network(net['name'])
        client.start(cname)
        step(f"Container {cname} started")


def cmd_stop(project, client, args):
    for service, cname in reversed(known_containers(project, client, args.services)):
        cont = client.container(cname)
        if cont and cont.get('status') == 'running':
            client.stop(cname)
            step(f"Container {cname} stopped")


def cmd_restart(project, client, args):
    cmd_stop(project, client, args)
    cmd_start(project, client, args)


def cmd_ps(project, client, args):
    rows = []
    for service, cname in known_containers(project, client, args.services):
        cont = client.container(cname)
        if cont:
            ports = ', '.join(f"{p['host']}->{p['container']}/{p.get('proto', 'tcp')}"
                              for p in cont.get('ports') or [])
            rows.append((cname, service, cont.get('status', '?'), ports))
    if args.quiet:
        for row in rows:
            print(row[0])
        return
    print(f"{'NAME':28} {'SERVICE':16} {'STATUS':10} PORTS")
    for row in rows:
        print(f"{row[0]:28} {row[1]:16} {row[2]:10} {row[3]}")


def cmd_build(project, client, args):
    built = False
    for name in (args.services or project.services):
        if name not in project.services:
            raise ComposeError(f"No such service: {name}")
        if project.services[name]['build']:
            build_service(project.services[name])
            built = True
    if not built:
        print("Nothing to build: no selected service has a 'build' section")


def cmd_logs(project, client, args):
    files = []
    for service, cname in known_containers(project, client, args.services):
        path = os.path.join(REPO_ROOT, 'log', f'{cname}.log')
        if os.path.exists(path):
            files.append((service, open(path, errors='replace')))
    if not files:
        print("No logs found")
        return
    width = max(len(s) for s, _ in files)
    prefix = len(files) > 1

    def emit(service, line):
        print(f"{service:{width}} | {line}" if prefix else line, end='' if line.endswith('\n') else '\n')

    for service, f in files:
        for line in f:
            emit(service, line)
    while args.follow:
        idle = True
        for service, f in files:
            for line in f:
                emit(service, line)
                idle = False
        if idle:
            time.sleep(0.5)


def cmd_config(project, client, args):
    print(json.dumps(project.to_dict(), indent=2))


COMMANDS = {
    'up': cmd_up, 'down': cmd_down, 'start': cmd_start, 'stop': cmd_stop,
    'restart': cmd_restart, 'ps': cmd_ps, 'build': cmd_build, 'logs': cmd_logs,
    'config': cmd_config,
}


def add_parser(subparsers):
    p = subparsers.add_parser("compose", help="Define and run multi-container applications")
    p.add_argument("-f", "--file", help="Compose file (default: compose.yaml / docker-compose.yml)")
    p.add_argument("-p", "--project-name", help="Project name (default: directory name)")
    sub = p.add_subparsers(dest="subcommand")

    up = sub.add_parser("up", help="Build, create and start services")
    up.add_argument("-d", "--detach", action="store_true",
                    help="Accepted for compatibility; services always run in the background")
    up.add_argument("--build", action="store_true", help="Build images before starting")
    up.add_argument("--force-recreate", action="store_true",
                    help="Recreate containers even if they already exist")
    up.add_argument("services", nargs="*")

    down = sub.add_parser("down", help="Stop and remove the project's containers")
    down.add_argument("-v", "--volumes", action="store_true", help="Also remove named volumes")

    for name, help_ in (("start", "Start existing services"), ("stop", "Stop services"),
                        ("restart", "Restart services"), ("build", "Build service images")):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("services", nargs="*")

    ps = sub.add_parser("ps", help="List the project's containers")
    ps.add_argument("-q", "--quiet", action="store_true", help="Only print container names")
    ps.add_argument("services", nargs="*")

    logs = sub.add_parser("logs", help="Show service output")
    logs.add_argument("-f", "--follow", action="store_true", help="Follow log output")
    logs.add_argument("services", nargs="*")

    sub.add_parser("config", help="Validate and print the resolved configuration")
    p.set_defaults(func=run, compose_parser=p)
    return p


def run(args, api_base):
    if not args.subcommand:
        args.compose_parser.print_help()
        return 1
    try:
        project = load_project(args.file, args.project_name)
        COMMANDS[args.subcommand](project, Client(api_base), args)
    except ComposeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
