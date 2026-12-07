# The presentation's demo through Horizon

| Step                                  | Where    | Why                                                          |
|---------------------------------------|----------|--------------------------------------------------------------|
| 1–5 Sign in, image, networks, SG, key | Horizon  |                                                              |
| 6–7 Instance, floating IP             | Horizon  | the S3 credentials and the SSH login come from the terminal  |
| 8 Internet, S3                        | terminal | they run inside the instance, over SSH                       |

## 1. Sign in

Open `http://192.168.122.11:30080/dashboard`.

| Field     | Value                                     |
|-----------|-------------------------------------------|
| Domain    | `Default`                                 |
| User Name | `admin`                                   |
| Password  | the admin password from INSTALL.md step 1 |

## 2. Upload the Ubuntu image

Horizon uploads from the browser's machine, so the image has to be there first: download
`https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-amd64.img`.

**Project → Compute → Images → Create Image**:

| Field      | Value                                     |
|------------|-------------------------------------------|
| Image Name | `ubuntu`                                  |
| File       | `ubuntu-24.04-minimal-cloudimg-amd64.img` |
| Format     | `QCOW2 - QEMU Emulator`                   |
| Visibility | `Public`                                  |

Then **Create Image**. The upload runs through Horizon and takes a moment.

## 3. Create the networks and a router

Two networks and a router connect the instance to the outside:

- **`public`** is the external network: the node's own LAN. Floating IPs and the router's gateway
  address come from its allocation pool. The node answers ARP for them on its uplink, so machines on
  the LAN reach them directly.
- **`demo-net`** (10.10.0.0/24) is the instance's network. It hands out the DNS server 1.1.1.1.
  Lightstack's DHCP answers no DNS itself.
- **`demo-router`** joins the two. It translates floating IPs to the instance, and translates the
  instance's own traffic to its gateway address (SNAT), which gives the instance internet access.

### 3a. The external network `public`

**Admin → Network → Networks → Create Network**, three tabs:

| Tab            | Field                 | Value                             |
|----------------|-----------------------|-----------------------------------|
| Network        | Name                  | `public`                          |
|                | Project               | `default`                         |
|                | Provider Network Type | `Local`                           |
|                | External Network      | checked                           |
|                | Create Subnet         | checked                           |
| Subnet         | Subnet Name           | `public-subnet`                   |
|                | Network Address       | `192.168.122.0/24`                |
|                | Gateway IP            | `192.168.122.1`                   |
| Subnet Details | Enable DHCP           | unchecked                         |
|                | Allocation Pools      | `192.168.122.240,192.168.122.249` |

Then **Create**. Lightstack takes no provider type into account; `Local` is the one that asks for no
further fields.

### 3b. The instance's network `demo-net`

**Project → Network → Networks → Create Network**:

| Tab            | Field            | Value          |
|----------------|------------------|----------------|
| Network        | Network Name     | `demo-net`     |
|                | Create Subnet    | checked        |
| Subnet         | Subnet Name      | `demo-subnet`  |
|                | Network Address  | `10.10.0.0/24` |
|                | Gateway IP       | empty          |
| Subnet Details | Enable DHCP      | checked        |
|                | DNS Name Servers | `1.1.1.1`      |

Then **Create**. An empty gateway gives the subnet its first address, 10.10.0.1. Lightstack's DHCP
answers no DNS itself, hence the name server.

### 3c. The router `demo-router`

**Project → Network → Routers → Create Router**:

| Field            | Value         |
|------------------|---------------|
| Router Name      | `demo-router` |
| External Network | `public`      |
| Enable SNAT      | checked       |

Then **Create Router**. Open `demo-router`, tab **Interfaces → Add Interface**, pick the subnet
`demo-net: 10.10.0.0/24 (demo-subnet)`, then **Submit**.

## 4. Create the security group `demo`

**Project → Network → Security Groups → Create Security Group**, Name `demo`, then **Create Security
Group**. Horizon opens its rules. **Add Rule** twice:

| Rule              | Direction | Open Port | Port | Remote | CIDR        |
|-------------------|-----------|-----------|------|--------|-------------|
| `Custom TCP Rule` | `Ingress` | `Port`    | `22` | CIDR   | `0.0.0.0/0` |
| `All ICMP`        | `Ingress` |           |      | CIDR   | `0.0.0.0/0` |

## 5. Create an SSH key

**Project → Compute → Key Pairs → Create Key Pair**:

| Field         | Value      |
|---------------|------------|
| Key Pair Name | `demo-key` |
| Key Type      | `SSH Key`  |

Then **Create Key Pair**. The browser downloads the private key, `demo-key.pem`. The SSH logins of
steps 7 and 8 run on the node and read it from `~/.ssh/lightstack-demo`, readable by you only.

## 6. Launch the instance

The user data, [`docs/presentation/config/demo-vm-user-data.yaml`](config/demo-vm-user-data.yaml), has
cloud-init install `s3cmd` and write the instance's S3 credentials.

```bash
eval "$(openstack ec2 credentials create -f shell --prefix ec2_ -c access -c secret)"
printf 'access_key = %s\nsecret_key = %s\n' "$ec2_access" "$ec2_secret"
```

Copy the two printed lines over `access_key` and `secret_key` in
`docs/presentation/config/demo-vm-user-data.yaml`.

**Project → Compute → Instances → Launch Instance**. In the tabs on the left; ↑ moves an entry into
*Allocated*, ↓ out of it:

| Tab             | What to do                                                                  |
|-----------------|-----------------------------------------------------------------------------|
| Details         | Instance Name `demo-vm`, Count `1`                                          |
| Source          | Select Boot Source `Image`, Create New Volume `No`, ↑ on `ubuntu`           |
| Flavor          | ↑ on `m1.small`                                                             |
| Networks        | ↑ on `demo-net`                                                             |
| Security Groups | ↓ on `default`, ↑ on `demo`                                                 |
| Key Pair        | `demo-key` allocated; ↑ on it if not                                        |
| Configuration   | Customization Script: paste the printed user data, `#cloud-config` included |

Then **Launch Instance**. `Create New Volume: No` boots from a local copy of the image, as the CLI does;
`Yes` would boot from a new volume instead.

## 7. Reach it from outside

A floating IP from `public` maps to the instance's port. Horizon allocates it and attaches it in one
dialog; the terminal block below only looks it up, so do this first:

1. **Project → Compute → Instances**. In `demo-vm`'s row, open the dropdown next to **Create
   Snapshot** and choose **Associate Floating IP**.
2. The dialog **Manage Floating IP Associations** says "No floating IP addresses allocated" under
   **IP Address**. Click the **+** beside it.
3. **Allocate Floating IP**: Pool `public`, the rest empty. **Allocate IP**.
4. Back in the first dialog, the new address is selected under **IP Address**, and **Port to be
   associated** shows `demo-vm: 10.10.0.x`. **Associate**.

The same in two steps, from the other side: **Project → Network → Floating IPs → Allocate IP To
Project**, Pool `public`, **Allocate IP**. Then **Associate** in the new address's row, port
`demo-vm: 10.10.0.x`, **Associate**.

Then in the terminal, log in to the instance with the key from step 5:

```bash
FIP=$(openstack floating ip list --port $(openstack port list --server demo-vm -f value -c ID) -f value -c "Floating IP Address")
ssh -i $HOME/.ssh/lightstack-demo -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ubuntu@$FIP
```

## 8. Reach the internet and put objects into the RGW

The first ping proves the router's SNAT, the second also DNS. Then `s3cmd` creates the bucket `demo`,
uploads a file and lists the bucket.

```bash
ping -c 3 1.1.1.1
ping -c 3 google.com
s3cmd mb s3://demo
echo "hello from $(hostname)" > hello.txt
s3cmd put hello.txt s3://demo/
s3cmd ls s3://demo
```
