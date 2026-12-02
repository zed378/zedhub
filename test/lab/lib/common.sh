#!/usr/bin/env bash

# Shared helpers for the privileged NAT harness. Callers pass only names that
# were created by the current run; helpers do not discover arbitrary resources.
lab_die() {
  echo "test-lab: $*" >&2
  return 1
}

lab_require_commands() {
  local command_name
  for command_name in "$@"; do
    command -v "$command_name" >/dev/null 2>&1 || lab_die "missing required command: $command_name"
  done
}

lab_ns_exec() {
  local namespace=$1
  shift
  case "$namespace" in
    zhlab-*) ip netns exec "$namespace" "$@" ;;
    *) lab_die "refusing namespace outside zhlab- prefix: $namespace" ;;
  esac
}

# lab_ns_spawn is lab_ns_exec for background use: call it as `lab_ns_spawn ns cmd &`.
# exec replaces the background subshell, so $! is the process itself and kill
# stops it; with lab_ns_exec, kill would only end the wrapper subshell.
lab_ns_spawn() {
  local namespace=$1
  shift
  case "$namespace" in
    zhlab-*) exec ip netns exec "$namespace" "$@" ;;
    *) lab_die "refusing namespace outside zhlab- prefix: $namespace" ;;
  esac
}

lab_ns_exists() {
  local namespace=$1
  case "$namespace" in zhlab-*) ;; *) return 1 ;; esac
  ip netns list | awk '{print $1}' | grep -Fx -- "$namespace" >/dev/null 2>&1
}

lab_delete_namespace() {
  local namespace=$1
  case "$namespace" in zhlab-*) ;; *) return 0 ;; esac
  if lab_ns_exists "$namespace"; then
    ip netns del "$namespace" || echo "test-lab: cleanup failed for namespace $namespace" >&2
  fi
}

lab_scoped_table() {
  local table=$1
  case "$table" in zhlab_*) ;; *) lab_die "refusing nft table outside zhlab_ prefix: $table" ;; esac
  printf '%s\n' "$table"
}
