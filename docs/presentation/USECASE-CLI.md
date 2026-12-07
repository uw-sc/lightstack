# The presentation's demo from the terminal

The demo runs one Ubuntu instance on Lightstack, reaches it from the LAN and the internet, and has it
put an object into Ceph's RGW with S3 credentials from Keystone. [INSTALL.md](INSTALL.md) installs
Lightstack and Horizon and wires the RGW to Keystone first. [USECASE-HORIZON.md](USECASE-HORIZON.md) runs the same demo through the
dashboard.

| What            | Where                                                                              |
|-----------------|------------------------------------------------------------------------------------|
| Client settings | [`docs/presentation/config/clouds.yaml`](config/clouds.yaml)                       |
| VM user data    | [`docs/presentation/config/demo-vm-user-data.yaml`](config/demo-vm-user-data.yaml) |

Run every block on the node, from the root of a checkout of this repository, as a user with sudo.

## 1. Use it

`docs/presentation/config/clouds.yaml` sets the OpenStack client up for the admin user at
`192.168.122.11`. Replace `CHANGE-ME` in it with the admin password from [INSTALL.md](INSTALL.md),
step 1. The block copies it to `~/.config/openstack/clouds.yaml`, where the client reads it in every
shell, with no variable to set.

```bash
install -D -m 600 docs/presentation/config/clouds.yaml $HOME/.config/openstack/clouds.yaml
openstack token issue
openstack catalog list
```

Run the steps below on the node, from the repository root.

## 2. Upload the Ubuntu image

The demo runs one instance, on Ubuntu: the S3 client of step 10 needs a newer system than cirros.

```bash
curl -fL -o docs/presentation/ubuntu-24.04-minimal-cloudimg-amd64.img https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-amd64.img
openstack image create --disk-format qcow2 --container-format bare --public --file docs/presentation/ubuntu-24.04-minimal-cloudimg-amd64.img ubuntu
```

**Pass =** the image `ubuntu` with status `active`.

**Caveat for the demo:** deleting the last server booted from an image also deletes that image's
data. The image stays `active` but no longer boots. Upload it again before booting from it a second
time.

## 3. Create the networks and a router

Two networks and a router connect the instance to the outside:

- **`public`** is the external network: the node's own LAN. Floating IPs and the router's gateway
  address come from its allocation pool. The node answers ARP for them on its uplink, so machines on
  the LAN reach them directly.
- **`demo-net`** (10.10.0.0/24) is the instance's network. It hands out a DNS server: 1.1.1.1, or the
  one in `DNS` if you export it. Lightstack's DHCP answers no DNS itself.
- **`demo-router`** joins the two. It translates floating IPs to the instance, and translates the
  instance's own traffic to its gateway address (SNAT), which gives the instance internet access.

The block reads the uplink, the LAN and its gateway from the node's default route. The pool is set in
its first line: unused LAN addresses, at least two, one for the router and one per floating IP. Change
them if needed, to addresses no other host uses and no DHCP server on the LAN hands out.

```bash
export POOL_START=192.168.122.240 POOL_END=192.168.122.249
UPLINK=$(ip -4 route show default | awk '{print $5; exit}')
EXT_GW=$(ip -4 route show default | awk '{print $3; exit}')
EXT_NET=$(ip -4 route show dev $UPLINK scope link | awk '{print $1; exit}')
echo "uplink $UPLINK, LAN $EXT_NET, gateway $EXT_GW, pool $POOL_START to $POOL_END"
openstack network create --external public
openstack subnet create public-subnet --network public --subnet-range $EXT_NET --gateway $EXT_GW --no-dhcp --allocation-pool start=$POOL_START,end=$POOL_END
openstack network create demo-net
openstack subnet create demo-subnet --network demo-net --subnet-range 10.10.0.0/24 --dns-nameserver ${DNS:-1.1.1.1}
openstack router create demo-router
openstack router set --external-gateway public demo-router
openstack router add subnet demo-router demo-subnet
openstack router show demo-router -c external_gateway_info
```

**Pass =** the router's `external_gateway_info` holds an address from the pool.

## 4. Open SSH and ping

A new security group lets everything out and nothing in. `demo` lets in SSH and ICMP.

```bash
openstack security group create demo
openstack security group rule create --protocol tcp --dst-port 22 demo
openstack security group rule create --protocol icmp demo
```

## 5. Create an SSH key

The block creates a new key without a passphrase at `~/.ssh/lightstack-demo`. If one is already there,
`ssh-keygen` asks `Overwrite (y/n)?`; answer `y`.
Lightstack stores the public half as the keypair `demo-key`, and the instance receives it through the
metadata service.

```bash
ssh-keygen -q -t rsa -b 3072 -N '' -C lightstack-demo -f $HOME/.ssh/lightstack-demo
openstack keypair create --public-key $HOME/.ssh/lightstack-demo.pub demo-key
```

**Pass =** the keypair `demo-key` with its fingerprint.

## 6. Get S3 credentials from Keystone

Keystone issues an EC2 key pair for the admin user in the project `default`. The RGW accepts it
because INSTALL.md step 3 pointed the RGW at Keystone. The block writes the pair, with the relay as
the endpoint, into an `s3cmd` configuration at `~/.s3cfg-lightstack-demo`. Step 7 needs the pair it
prints, and step 10 uses the file from the node.

The first line sets `ec2_access` and `ec2_secret` from Keystone's answer, and the rest writes the
configuration with them.

```bash
eval "$(openstack ec2 credentials create -f shell --prefix ec2_ -c access -c secret)"
cat > $HOME/.s3cfg-lightstack-demo <<EOF
[default]
access_key = ${ec2_access}
secret_key = ${ec2_secret}
host_base = 192.168.122.11:7480
host_bucket = 192.168.122.11:7480
use_https = False
EOF
cat $HOME/.s3cfg-lightstack-demo
```

**Pass =** a configuration with a non-empty `access_key` and `secret_key`.

## 7. Boot the instance

The user data, [`docs/presentation/config/demo-vm-user-data.yaml`](config/demo-vm-user-data.yaml), has
cloud-init do two things at first boot:

- **Install `s3cmd` and `ping`.** Installing them needs the router's SNAT and the subnet's DNS server,
  so a finished cloud-init already shows the instance reaches the internet.
- **Write the S3 configuration** to `/home/ubuntu/.s3cfg`, readable by `ubuntu` only. `defer: true`
  writes it once the user `ubuntu` exists. The instance comes up holding its S3 credentials; nobody
  copies them in.

Lightstack serves the user data through its metadata service, so anything inside the instance that
reaches 169.254.169.254 can read the keys. That is fine for a demo.

Before running the block, set `access_key` and `secret_key` in
`docs/presentation/config/demo-vm-user-data.yaml` to the pair step 6 printed. Step 6 creates a new
pair on every run, so update them on every clean rerun. `host_base` and `host_bucket` already hold
the node's address, `192.168.122.11:7480`.

```bash
openstack server create --flavor m1.small --image ubuntu --network demo-net --key-name demo-key --security-group demo --user-data docs/presentation/config/demo-vm-user-data.yaml --wait demo-vm
openstack console url show demo-vm
```

**Pass =** `status` `ACTIVE`, with an address in 10.10.0.0/24. The console URL opens the instance's
noVNC console on the node's port 6080.

## 8. Reach it from outside

A floating IP from `public` maps to the instance's port. The block waits until the instance has fetched
its key and SSH answers, then logs in with the key and waits for cloud-init to finish.

```bash
PORT=$(openstack port list --server demo-vm -f value -c ID)
FIP=$(openstack floating ip create public --port $PORT -f value -c floating_ip_address)
echo "demo-vm is reachable at $FIP"
for i in $(seq 60); do ssh -i $HOME/.ssh/lightstack-demo -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o BatchMode=yes -o LogLevel=ERROR ubuntu@${FIP} true 2>/dev/null && break; sleep 5; done
ssh -i $HOME/.ssh/lightstack-demo -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR ubuntu@${FIP} 'hostname; ip -4 -br addr; cloud-init status --wait; s3cmd --version; ls -l .s3cfg'
```

**Pass =** the floating IP from the pool, then `demo-vm`, its 10.10.0.x address, `status: done`,
`s3cmd version …` and `.s3cfg` as `-rw------- 1 ubuntu ubuntu`. No password was asked for: the key was
injected. From any machine on the LAN that has the key, `ssh -i ~/.ssh/lightstack-demo
ubuntu@<floating IP>` logs in interactively.

## 9. Reach the internet from it

```bash
FIP=$(openstack floating ip list --port $(openstack port list --server demo-vm -f value -c ID) -f value -c "Floating IP Address")
ssh -i $HOME/.ssh/lightstack-demo -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR ubuntu@${FIP} 'ping -c 3 1.1.1.1; ping -c 3 google.com'
```

**Pass =** three replies from each, `0% packet loss`. The first ping proves the router's SNAT, and the
second also proves DNS.

## 10. Put objects into the RGW from the instance

The instance uses the configuration cloud-init wrote in step 7. It creates the bucket `demo`, uploads a
file and lists the bucket. The last line reads the object back from the node, with the same
credentials, to show it landed in the RGW.

```bash
FIP=$(openstack floating ip list --port $(openstack port list --server demo-vm -f value -c ID) -f value -c "Floating IP Address")
ssh -i $HOME/.ssh/lightstack-demo -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR ubuntu@${FIP} 's3cmd mb s3://demo; echo "hello from $(hostname)" > hello.txt; s3cmd put hello.txt s3://demo/; s3cmd ls s3://demo'
curl -s --aws-sigv4 aws:amz:us-east-1:s3 --user "$(awk '/^access_key/ {print $3}' $HOME/.s3cfg-lightstack-demo):$(awk '/^secret_key/ {print $3}' $HOME/.s3cfg-lightstack-demo)" http://192.168.122.11:7480/demo/hello.txt
```

**Pass =** `Bucket 's3://demo/' created`, the upload, the listing with `s3://demo/hello.txt`, then
`hello from demo-vm` from the node.

## Troubleshooting

- **`s3cmd` cannot connect to port 7480.** The relay is not running: `sudo systemctl status rgw-relay`.
  It ends when the node reboots; run the last four lines of [PREREQUISITES.md](PREREQUISITES.md) step 2
  again.
- **`s3cmd` answers `403` with `InvalidAccessKeyId` or `AccessDenied`.** The RGW does not ask Keystone
  yet. Run the last three lines of [INSTALL.md](INSTALL.md) step 3 again. Running `bash deployments/rook/setup-rook-rgw.sh`
  again (PREREQUISITES.md, step 2) resets the configuration and has the same effect.
- **A guest gets no DHCP lease**, and its console log shows an `IPv4LL` or 169.254 address. firewalld is
  running.
