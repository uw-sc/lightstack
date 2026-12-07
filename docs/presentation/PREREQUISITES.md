# Node prerequisites for the presentation

One node runs k3s under the name `lightstack-demo`, and a minikube VM on the same node runs Ceph with
an RGW (S3). `docs/presentation/config/lightstack-values.yaml` pins Lightstack to the node name, so change both or
neither.

## 1. Check the node

This block only reads. It changes nothing.

```bash
missing=0
for t in curl openssl ip ss helm minikube socat; do command -v $t >/dev/null || { echo "MISSING: $t"; missing=1; }; done
test -c /dev/kvm || { echo "MISSING: /dev/kvm (KVM; nested virtualisation on a VM node)"; missing=1; }
test -S /run/libvirt/libvirt-sock || test -S /run/libvirt/virtqemud-sock || { echo "MISSING: a libvirt socket in /run/libvirt"; missing=1; }
for m in br_netfilter xt_physdev xt_comment xt_CT; do test -d /sys/module/$m || grep -qE "/$m\.ko" /lib/modules/$(uname -r)/modules.dep /lib/modules/$(uname -r)/modules.builtin 2>/dev/null || { echo "MISSING: kernel module $m"; missing=1; }; done
pgrep -x firewalld >/dev/null && { echo "MISSING: firewalld stopped (it is running)"; missing=1; }
test -e /sys/fs/selinux/enforce && test "$(cat /sys/fs/selinux/enforce)" = 1 && { echo "MISSING: SELinux permissive (it is enforcing)"; missing=1; }
for p in 35357 8774 8775 8776 9292 9696 6080; do ss -Hltn "sport = :$p" | grep -q . && { echo "MISSING: port $p free (it is in use)"; missing=1; }; done
curl -sk -o /dev/null --max-time 3 https://registry:5000/v2/ || { echo "MISSING: the registry at registry:5000 (does the node resolve registry?)"; missing=1; }
id -nG | grep -qw libvirt || { echo "MISSING: membership in group libvirt (minikube kvm2)"; missing=1; }
awk '/^MemAvailable:/ {exit ($2 < 8388608)}' /proc/meminfo || { echo "MISSING: 8 GiB of available memory (the Ceph VM)"; missing=1; }
[ $missing = 0 ] && echo "PREREQS OK" || echo "PREREQS FAILED"
```

## 2. Set up the node

The block, in order:

- **k3s** runs under the node name `lightstack-demo`, with SELinux support. Its kubeconfig is copied
  to `~/.kube/lightstack-demo.yaml`, so an existing `~/.kube/config` stays untouched.
- **k3s trusts `registry:5000`**, whose certificate is self-signed, and pulls the Lightstack image as
  a check.
- **libvirt's `default` network**, which minikube needs, moves to 192.168.151.0/24 if it clashes with
  the node's own 192.168.122.0/24, and starts.
- **`setup-rook-rgw.sh`** starts the minikube VM `rook` with a one-node Ceph and an RGW on NodePort
  30080, with its own kubeconfig `~/.kube/rook.yaml`. Ceph takes several minutes on the first run.
- **A relay**, `socat` as the systemd unit `rgw-relay`, forwards the node's port 7480 to the RGW. The
  minikube VM's network is isolated, so the instances reach the RGW only through the node. The unit
  ends when the node reboots; run the last four lines again after one.

```bash
curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--selinux" sh -s - --node-name lightstack-demo
mkdir -p $HOME/.kube
sudo install -m 600 -o $(id -u) -g $(id -g) /etc/rancher/k3s/k3s.yaml $HOME/.kube/lightstack-demo.yaml
export KUBECONFIG=$HOME/.kube/lightstack-demo.yaml
for i in $(seq 60); do kubectl get node lightstack-demo >/dev/null 2>&1 && break; sleep 2; done
kubectl wait --for=condition=Ready node/lightstack-demo --timeout=120s
openssl s_client -connect registry:5000 -servername registry </dev/null 2>/dev/null | openssl x509 | sudo tee /etc/rancher/k3s/registry-ca.crt >/dev/null
sudo tee /etc/rancher/k3s/registries.yaml >/dev/null <<'EOF'
mirrors:
  "registry:5000":
    endpoint:
      - "https://registry:5000"
configs:
  "registry:5000":
    tls:
      ca_file: /etc/rancher/k3s/registry-ca.crt
EOF
sudo systemctl restart k3s
sudo /usr/local/bin/k3s crictl pull registry:5000/lightstack:latest
if sudo virsh -c qemu:///system net-info default | grep -qE '^Active: +no' && ip -o -4 addr show | grep -q ' 192\.168\.122\.'; then
  sudo virsh -c qemu:///system net-dumpxml default | sed 's/192\.168\.122\./192.168.151./g' > /tmp/defnet.xml
  sudo virsh -c qemu:///system net-undefine default
  sudo virsh -c qemu:///system net-define /tmp/defnet.xml
  rm -f /tmp/defnet.xml
fi
sudo virsh -c qemu:///system net-start default 2>/dev/null
sudo virsh -c qemu:///system net-autostart default
KUBECONFIG=$HOME/.kube/rook.yaml bash deployments/rook/setup-rook-rgw.sh
NODE_IP=$(kubectl --kubeconfig $HOME/.kube/lightstack-demo.yaml get node lightstack-demo -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
RGW_IP=$(KUBECONFIG=$HOME/.kube/rook.yaml minikube -p rook ip)
sudo systemd-run --collect --unit rgw-relay socat TCP-LISTEN:7480,bind=$NODE_IP,fork,reuseaddr TCP:$RGW_IP:30080
curl -s -o /dev/null -w 'relay: %{http_code}\n' --retry 5 --retry-delay 1 --retry-connrefused http://$NODE_IP:7480/
```

[TEARDOWN.md](TEARDOWN.md) removes Ceph and k3s again.
