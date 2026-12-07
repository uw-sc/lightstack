# Lightstack on k3s for the presentation

One node runs k3s and Lightstack, in real mode with SQLite, and Horizon as its dashboard. The charts
and Lightstack's image come from `registry:5000`:

| What           | Where                                                                                  |
|----------------|----------------------------------------------------------------------------------------|
| Chart          | `oci://registry:5000/charts/lightstack`, its highest release                           |
| Horizon chart  | `oci://registry:5000/charts/lightstack-horizon`, its highest release                   |
| Image          | `registry:5000/lightstack:latest`                                                      |
| Values         | [`docs/presentation/config/lightstack-values.yaml`](config/lightstack-values.yaml)     |
| Horizon values | [`docs/presentation/config/horizon-values.yaml`](config/horizon-values.yaml)           |
| RGW settings   | [`docs/presentation/config/rgw-keystone-config.yaml`](config/rgw-keystone-config.yaml) |

[PREREQUISITES.md](PREREQUISITES.md) prepares the node. Run every block on the node, from the root of
a checkout of this repository, and all of them in one shell: step 1 sets `KUBECONFIG` and `NODE_IP`
for the blocks after it.

## 1. Install Lightstack

Real mode runs privileged, so the namespace gets the `privileged` Pod Security label first. `helm
install` installs Lightstack from the provided chart. Replace `CHANGE-ME` with the demo's admin
password. The token-signing secret is random.

```bash
export KUBECONFIG=$HOME/.kube/lightstack-demo.yaml
kubectl create namespace lightstack
kubectl label namespace lightstack pod-security.kubernetes.io/enforce=privileged
helm install lightstack oci://registry:5000/charts/lightstack --namespace lightstack -f docs/presentation/config/lightstack-values.yaml --set secrets.jwtSecret="$(openssl rand -hex 32)" --set secrets.adminPassword='CHANGE-ME' --wait --timeout 5m
kubectl -n lightstack get pods -o wide
NODE_IP=$(kubectl get node lightstack-demo -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
curl -s -w '\n' http://$NODE_IP:35357/readyz
```

## 2. Install Horizon

Horizon, the OpenStack dashboard, is installed into its own namespace `horizon`, beside a memcached
for its sessions. It calls Lightstack from inside the cluster, at the node's address. That address
matters: Lightstack builds the service catalog and the console links from the address it was called
at, and the console link has to open in your browser.

```bash
helm install horizon oci://registry:5000/charts/lightstack-horizon --namespace horizon --create-namespace -f docs/presentation/config/horizon-values.yaml --set horizon.secretKey="$(openssl rand -hex 32)" --wait --timeout 15m
kubectl -n horizon get pods -o wide
curl -s -o /dev/null -w 'horizon: %{http_code}\n' http://$NODE_IP:30080/dashboard/auth/login/
echo "Horizon: http://$NODE_IP:30080/dashboard"
```

## 3. Wire the RGW to Lightstack

The block points the RGW's S3 authentication at Lightstack's Keystone, restarts the RGW and waits
for it.

```bash
kubectl --kubeconfig $HOME/.kube/rook.yaml --context rook apply -f docs/presentation/config/rgw-keystone-config.yaml
kubectl --kubeconfig $HOME/.kube/rook.yaml --context rook -n rook-ceph delete pod -l app=rook-ceph-rgw,rook_object_store=my-store --wait
kubectl --kubeconfig $HOME/.kube/rook.yaml --context rook -n rook-ceph wait pod -l app=rook-ceph-rgw,rook_object_store=my-store --for=condition=Ready --timeout=180s
```

## Next

The demo runs in the terminal, [USECASE-CLI.md](USECASE-CLI.md), or through the dashboard,
[USECASE-HORIZON.md](USECASE-HORIZON.md). [TEARDOWN.md](TEARDOWN.md) removes it again.
