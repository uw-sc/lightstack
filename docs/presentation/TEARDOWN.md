# Teardown after the presentation

```bash
sudo systemctl stop rgw-relay
sudo systemctl reset-failed rgw-relay 2>/dev/null
minikube -p rook delete
sudo /usr/local/bin/k3s-uninstall.sh
for d in $(sudo virsh -c qemu:///system list --all --name | grep '^instance-'); do sudo virsh -c qemu:///system destroy $d; sudo virsh -c qemu:///system undefine $d; done
sudo rm -rf /var/lib/lightstack
rm -f $HOME/.kube/rook.yaml $HOME/.kube/lightstack-demo.yaml
```
