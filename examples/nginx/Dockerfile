FROM freebsd:current

RUN ASSUME_ALWAYS_YES=true pkg bootstrap -f && pkg update && pkg install -y nginx && pkg clean -a

COPY index.html /usr/local/www/nginx-dist/

CMD ["nginx", "-g", "daemon off;"]