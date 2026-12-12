#!/bin/bash
# eif_url, realm_id, table and key_id come from Terraform's templatefile.
# shellcheck disable=SC2154
# Parent instance: fetch the published EIF, check its measurement, run the
# enclave and proxy vsock <-> 443. The enclave holds TLS, the realm and the
# journal (kept on the parent disk, sealed under the state key, so the parent
# only ever sees ciphertext).
set -euo pipefail
dnf install -y aws-nitro-enclaves-cli socat
systemctl enable --now nitro-enclaves-allocator.service
curl -fsSL "${eif_url}" -o /opt/realm.eif
# The measurement printed here is the one pinned in the KMS key policy.
nitro-cli describe-eif --eif-path /opt/realm.eif
nitro-cli run-enclave --eif-path /opt/realm.eif --cpu-count 1 --memory 1024 --enclave-cid 16
cat >/etc/systemd/system/realm-proxy.service <<UNIT
[Unit]
Description=443 to the enclave
[Service]
Restart=always
ExecStart=/usr/bin/socat TCP-LISTEN:443,fork,reuseaddr VSOCK-CONNECT:16:8443
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable --now realm-proxy
echo "realm_id=${realm_id} table=${table} key_id=${key_id}" >/etc/realm.conf
