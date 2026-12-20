# dockermock

> A lightweight containerization engine built from the ground up for running isolated workloads with minimal overhead.

**dockermock** — a lightweight containerization engine that provides the core building blocks needed to build, create, run, network, and manage isolated containers.

The project focuses on keeping the runtime small while still providing features you'd expect from a modern container workflow.

It is primarily written in **Python**, with **C** used for low-level operations.

## Features

* **Build images** — Create reusable filesystem images for containers.
* **Container lifecycle** — Create, start, stop, and remove containers from images.
* **Internet access** — Containers can communicate with external networks.
* **Network isolation** — Container networking is separated from the host.
* **Port forwarding** — Expose container services through host ports.
* **Fast container creation** — Copy-on-write storage allows containers to be created without copying entire filesystems.
* **Resource limiting** — Limit resources available to individual containers.
* **Disk quotas** — Control the amount of storage a container can consume.
* **Service discovery** — Containers can communicate with each other using container names.
* **Minimal dependencies** — The runtime intentionally keeps the external dependency footprint small.

## Architecture

At its core, `dockermock` is responsible for coordinating a few fundamental pieces:

```text
                         dockermock
                             │
              ┌──────────────┼──────────────┐
              │              │              │
              ▼              ▼              ▼
           Images        Containers      Networking
              │              │              │
              │              │              │
              ▼              ▼              ▼
           Storage       Isolation      Port Mapping
                             │
                             ▼
                       Running Workload
```

The runtime manages the lifecycle of a container from an image through to a running process, while keeping storage, networking, and resource management separate from the core container lifecycle.

## Images

Images provide the filesystem used by containers.

A single image can be used to create multiple containers without maintaining independent copies of the underlying data.

```text
                    Image
                      │
             ┌────────┼────────┐
             ▼        ▼        ▼
         Container  Container  Container
             A          B          C
```

This makes it possible to create containers quickly while keeping storage usage low.

[View Demo](https://github.com/user-attachments/assets/b9a85dd6-da4e-4366-9e68-c01584b71090)

## Containers

A container represents an isolated execution environment created.

The runtime manages the container lifecycle:

```text
        Image
          │
          ▼
       Create
          │
          ▼
        Start
          │
          ▼
       Running
          │
       ┌──┴──┐
       ▼     ▼
     Stop   Restart
       │
       ▼
      Remove
```

Each container has its own filesystem, networking configuration, resource limits, and lifecycle.

[View Demo](https://github.com/user-attachments/assets/0cd7a076-e391-4f3c-91c4-b2302d33871d)

## Networking

Containers have their own network environment while still being able to communicate with the outside world.

A simplified setup looks like:

```text
                       Internet
                          │
                          ▼
                    ┌───────────┐
                    │   Host    │
                    └─────┬─────┘
                          │
                    Network Layer
                          │
              ┌───────────┴───────────┐
              │                       │
              ▼                       ▼
        ┌───────────┐           ┌───────────┐
        │ Container │           │ Container │
        │    web    │           │    db     │
        │   :8080   │           │   :5432   │
        └───────────┘           └───────────┘
```

Port mappings allow services inside a container to be exposed through a host port.

For example (on host):

```text
localhost:8080  ──────►  web:80
external_ip:8080 ──────► web:80
```
## Service Discovery

Containers can address each other using their names instead of having to know dynamically assigned addresses.

For example:

```text
web ─────► database:5432
```

This makes multi-container applications easier to configure and allows containers to be recreated without requiring applications to track their individual network addresses.

[View Demo](https://github.com/user-attachments/assets/e4afb148-9920-4e38-9a73-dafd077d5043)

## Storage

Container filesystems use copy-on-write storage.

Instead of creating a complete copy of an image every time a container is created, containers can share the underlying image data while maintaining their own writable layer.

This makes container creation both **fast** and **storage-efficient**.

The storage layer also provides disk quotas, allowing individual containers to be constrained independently.

## Resource Limits

A container should not be able to consume unlimited host resources.

`dockermock` provides resource controls that can be applied to individual containers, allowing workloads to be constrained independently.

This is particularly useful when running multiple containers on the same machine.

## Isolation

Containers are isolated from the host and from one another.

The runtime creates an execution environment where processes, filesystems, networking, and resource limits can be managed independently.


## Implementation

`dockermock` is primarily implemented in:

### Python

Used for the higher-level runtime and quick prototyping:

* Container lifecycle
* Image management
* Configuration
* Networking orchestration
* Resource management
* CLI functionality

### C

Used where lower-level system interaction and performance matter.

The goal is to keep the majority of the implementation easy to understand while still allowing performance-critical components to operate close to the operating system.

## Design Goals

The project was built around a few simple goals:

### Lightweight

Keep the runtime small and avoid unnecessary external infrastructure.

### Fast

Container creation should be cheap enough that creating a new container doesn't feel like copying a virtual machine.

### Isolated

Containers have clear boundaries between their processes, filesystems, networking, and resources.

### Simple

The user should interact with containers rather than having to understand the underlying system primitives.

### Hackable

The implementation should be small enough that it is possible to understand how the major pieces of a container engine fit together.

## Example

The intended workflow is as follows:

```bash
# Build an image
image_builder -t python3:latest .

# Create a container
dockermock containers create --name python-server --network backend -p 8080:8080 python3:latest python3 -m http.server 8080

# Start it
dockermock containers start python-server

# Run a command inside containers
dockermock exec python-server sh

# Stop it
dockermock containers stop python-server

# Remove it
dockermock container rm python-server
```

The CLI and internal APIs are still evolving as the project develops.

## Compose

Multi-container applications can be described in a `compose.yaml` file (a subset of the Docker Compose format) and managed together:

```bash
cd examples/compose
dockermock compose up --build     # build images, create network/volumes, start services in depends_on order
dockermock compose ps             # list the project's containers
dockermock compose logs -f web    # follow a service's output
dockermock compose stop|start|restart [service...]
dockermock compose down           # stop and remove the project's containers
dockermock compose config         # print the resolved configuration
```

Supported keys: `name`, `services` (`image`, `build`, `container_name`, `command`, `entrypoint`, `environment`, `env_file`, `ports`, `volumes`, `working_dir`, `user`, `restart`, `networks`, `network_mode: host`, `depends_on`), and top-level `networks` / `volumes` (including `external`). `${VAR}` / `${VAR:-default}` are read from the shell and from a `.env` file.

Each project gets its own `<project>_default` network, and services can reach each other by **service name** (e.g. `redis:6379`). Containers are named `<project>-<service>` unless `container_name` is set.

## Why Build This?

The motivation was simpler:

**I wanted to understand what actually goes into building a container runtime.**

Instead of starting with a large existing runtime and treating containers as a black box, `dockermock` breaks the problem down into its fundamental pieces:

```text
              Container Runtime
                     │
       ┌─────────────┼─────────────┐
       │             │             │
       ▼             ▼             ▼
    Storage       Isolation     Networking
       │             │             │
       └─────────────┼─────────────┘
                     │
                     ▼
                Resource Control
                     │
                     ▼
               Container Engine
```

## Project Status

`dockermock` is a personal systems project and is actively evolving.

The architecture, CLI, and internal interfaces may change as new features are added and existing components are improved.

The project is primarily intended as a learning and day-to-day usages.

## Demos for Features

### Host-Container File sharing
We can share directories on host with containers to securely share data with containers. This seperates data lifecycle and container lifecycle. 

[BindMounts](https://github.com/user-attachments/assets/d9f584c8-87f6-4ffe-b77a-385a24bb4391)


## How to Install

1. Clone git repo: `git clone https://github.com/krishna2992/dockermock.git`
2. cd `dockermock`
3. Install using `misc/install.sh` : `sudo misc/install.sh`
4. Above step will auto create datasets, configure pf and database for application

[View demo](https://github.com/user-attachments/assets/2072f869-7bad-4948-8f07-f538fcf1fde8)

## Run Service
1. Go to repo root: `cd dockermock`
2. Run: `misc/start.sh`
3. This will start service in background with pid written to `./run/server.pid`

[View Demo](https://github.com/user-attachments/assets/51f67229-dda4-4eac-923a-f350ea603e71)
