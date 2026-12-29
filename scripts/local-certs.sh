#!/bin/sh
set -eu
umask 077
mkdir build/dev
cd build/dev
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -x509 -nodes -days 1 \
  -subj /CN=LocalDemo -keyout ca.key -out ca.crt
for role in edge agent; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$role" -keyout "$role.key" -out req
  printf "subjectAltName=DNS:%s.test\nbasicConstraints=CA:FALSE\n" "$role" > ext
  openssl x509 -req -in req -CA ca.crt -CAkey ca.key -CAcreateserial \
    -extfile ext -days 1 -out "$role.crt"
done
rm ca.key req ext
