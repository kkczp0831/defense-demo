#!/bin/bash

for f in /secret-init/*.sql; do
    docker_process_sql --database="$MYSQL_DATABASE" <"$f"
done
