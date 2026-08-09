#!/usr/bin/env bash
set -euo pipefail

sed -i 's/^AllowTcpForwarding .*/AllowTcpForwarding yes/' /config/sshd/sshd_config
sed -i 's/^#LogLevel .*/LogLevel VERBOSE/' /config/sshd/sshd_config
