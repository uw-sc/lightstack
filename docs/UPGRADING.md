# Upgrading Lightstack

One section per release, newest first. Each says what to do when upgrading to that release from
the one before it. A fresh install needs none of it.

## v0.7.0

### The migration squash

v0.7.0 restarts the database migrations. The migrations of earlier releases are replaced by one
baseline, `001`, for each backend. From v0.7.0 on, a release adds at most one migration, named
after the release (`002_v0.8.0`).

Nothing is upgraded in place. A database migrated by an earlier Lightstack is refused, untouched,
at start, by `lightstack-migrate up`, `down`, `goto` and `force`, and, on SQLite, by `check`:

```text
the database is at migration version 59, from before the migration squash. Recreate the database. See docs/UPGRADING.md, "The migration squash"
```

`lightstack-migrate status` prints `Status: PRE-SQUASH` with the same message and exits 1.

So install v0.7.0 on an empty database. Nothing in the old one carries over; back it up first only
if you may go back to the earlier release (`pg_dump` on PostgreSQL, `lightstack-migrate backup` on
SQLite).

In real mode, first remove what the earlier install created on each node: its guests, their
networks and its node-local storage. Do it while the old database still exists, because the
teardown reads it to find them. Run the earlier build's `cleanup` command with its configuration
(`lightstack cleanup -config …`), or uninstall its Helm release with `dataRetentionPolicy: delete`.

With Lightstack stopped, empty the database:

- **PostgreSQL**: drop the database and create it again, empty and with the same owner.
- **SQLite**: move the database file away, together with its `-wal` and `-shm` files. v0.7.0
  creates it at its first start.
- **Docker Compose** (`deployments/docker-compose.yml`): `docker compose -f deployments/docker-compose.yml down -v`
  removes the database volume.
- **The shared development and test database**: `make db-down && make db-up`.

Then start v0.7.0: `up -d` with Compose, or `helm upgrade` to the v0.7.0 chart and image on
Kubernetes. On bare metal, the checkout at `/opt/lightstack` that `scripts/deploy-single-node.sh`
creates, run as root:

```bash
cp /opt/lightstack/config/lightstack.yaml /root/lightstack.yaml.keep
git -C /opt/lightstack fetch origin --tags
git -C /opt/lightstack checkout -f v0.7.0
cp /root/lightstack.yaml.keep /opt/lightstack/config/lightstack.yaml
make -C /opt/lightstack build
systemctl start lightstack.service
```

The deploy script writes the node's configuration over the tracked `config/lightstack.yaml`, so
the copy keeps it across the forced checkout.

> **Never run an earlier Lightstack on a v0.7.0 database.** The old build reads the restarted
> numbering as its own. On PostgreSQL it applies its migrations from `002` over the baseline,
> inserts the default security group's two egress rules a second time and stops, dirty, at `003`.
> Going back to an earlier release therefore means recreating the database, or restoring a backup
> taken before the upgrade. The old build predates every check, so nothing stops it.

### PostgreSQL 19

Lightstack is built and tested against PostgreSQL 19, which is now the minimum. CI, the Compose
files and `make db-up` run `postgres:19.0-alpine`, and `scripts/deploy-single-node.sh` installs
`postgresql-19`.

PostgreSQL does not open a data directory of an earlier major version. A Compose volume a
PostgreSQL 18 image initialised stops the `postgres` container at start, and Lightstack waits for
it:

```text
there appears to be PostgreSQL data in:
  /var/lib/postgresql/18/docker
```

The migration squash recreates the database anyway: `docker compose -f deployments/docker-compose.yml down -v`
removes the old volume, and `make db-down && make db-up` replaces the development database. An
external PostgreSQL server of an earlier version is upgraded with PostgreSQL's own tools
(`pg_upgrade`) before v0.7.0 is installed on it.

### Security-group membership reaches the ports

A server's security groups now live on its ports, the list the firewall is built from. Adding or
removing a group through the compute API changes the ports, and with them what reaches the server.
It used to change a separate record that the firewall never read, so a group added to a running
server opened nothing and a group removed closed nothing.

| | before | after |
|---|---|---|
| `addSecurityGroup` / `removeSecurityGroup` | changed a record of the server's; the ports and the firewall stayed as they were | change every port of the server, and its chains on its node, before the answer |
| the group in either action | by name only | by name or by id, as server create, resolved in the server's project |
| either action on a server with no port | `202` | `404`, "instance_id `<id>` could not be found as device id on any ports", as upstream |
| removing a server's last group | `400 cannot remove last security group from instance` | `202`, as upstream: its ports carry no group and admit replies only |
| a server's `security_groups` | its own record, with `default` invented when it held none | its ports' groups, one entry per port and group; no key when they carry none |
| an interface attached with `net_id` | a port with no group | a port in the project's `default` group, created if missing; the server's other groups are not copied, as upstream |
| `PUT /v2.0/ports/{id}` with `security_groups` | ignored, or `400 no updates provided` when it was the only field | replaces the port's groups and converges its chains before the answer |
| `POST /v2.0/ports` with `security_groups: []` or `null` | the port got `default` | the port gets no group; absent still gives `default` |
| `GET /v2.0/security-groups?id=…&name=…` | every group of the project | the groups matching `id` (repeatable) and `name` |
| deleting a group a port carries | `204`, and the group left every port | `409 SecurityGroupInUse`, as upstream |
| deleting a group that does not exist or is another project's | `204` | `404` |
| deleting a port or a server whose port has a floating IP | the floating IP kept its fixed IP, router and `ACTIVE`, and its NAT stayed | the floating IP loses its port, fixed IP and router and goes `DOWN` in the same step, and the network node stops forwarding it before the answer |
| the `forceDelete` server action | deleted the instance row and its domain; the server's ports and volume attachments stayed | deletes the server as `DELETE` does: its boot ports go, ports attached by id are detached, its volumes are released |
| any real-mode change — a port's groups, a rule, a floating IP, a router, a network, a subnet, a port, a port forwarding — that the node holding its state cannot apply, or that waits more than one second | answered success | `500`, and the change is undone; a deletion keeps its record |
| a server's `security_groups` naming a group of another project that an administrator put on its port by id | named to the tenant | named only to an administrator, as upstream, which skips a group its caller cannot list |
| a server deletion whose boot port is a port forwarding's internal port | the forwarding went, its floating IP kept its router and `ACTIVE` | the floating IP is freed with it, as a port's deletion frees it: no router, `DOWN` |
| a deletion that loses a race with another deletion of the same server | `404`, and the tenant's detached port was bound back to its old node | `404`; the port stays as the winning deletion left it |

#### The Networking API

| | before | after |
|---|---|---|
| `GET /v2.0/security-groups` with `description`, `project_id`, `tenant_id`, `stateful`, `revision_number`, `shared` or the tag filters | ignored: every group of the project | honoured, as upstream; an administrator's `project_id` names any project; a boolean filter that is not one answers `400` |
| a group's representation | no `stateful`, `revision_number`, `shared` or `tags` | all four: `stateful` as created, `revision_number` from `0`, one more on every update and on every rule added or deleted; `shared: false`, `tags: []` |
| creating a group with `"stateful": false` | ignored | a stateless group: its ports' traffic is not connection-tracked. A port carrying stateful and stateless groups at once answers `409 SecurityGroupConflict`, and changing `stateful` on a group a port carries `409 SecurityGroupInUse` |
| `PUT` or `DELETE` of a group with `If-Match: revision_number=<n>` | ignored | `412 RevisionNumberConstraintFailed` when the revision differs; `400 Bad if-match request` for two `revision_number=` tags or a number that does not parse. Other entity tags, `*` among them, are still ignored |
| a new group's rules | none | two egress rules, IPv4 and IPv6, as upstream |
| creating a rule upstream refuses: a `direction`, `ethertype` or `protocol` it does not know; ports without a protocol, on one without ports, or out of range; a `remote_ip_prefix` that is no address or network, or of the other family; a remote prefix and a remote group together | `201`, stored as sent | `400` under upstream's name (`SecurityGroupRuleInvalidProtocol`, `InvalidCIDR`, `SecurityGroupRuleParameterConflict`, `SecurityGroupProtocolRequiredWithPorts`, …), storing nothing |
| a rule whose `security_group_id` is not a UUID | `404` | `400`, as upstream |
| a boolean query filter — a group listing's `shared` and `stateful`, a network listing's `shared` and `router:external`, a subnet listing's `enable_dhcp`, Cinder's `?usage=` | ignored by the group listing; the network and subnet listings and Cinder took Go's `strconv.ParseBool` words (`1`/`0`, `t`/`f`, `true`/`false`, some capitalisations) and ignored any other | upstream's words, in any case: `yes`/`no`, `y`/`n` and `on`/`off` too |
| a rule's `remote_ip_prefix`, `protocol`, `ethertype` and ports | stored as sent | stored as upstream stores them: an address as its host prefix (`192.0.2.10` → `192.0.2.10/32`), a netmask as a prefix length, a protocol name lowercased and `any` as none, an IPv6 rule's `icmp` as `ipv6-icmp`, ports `1`–`65535` as none, `ipv4` as `IPv4` |
| a `default` group created from now on, and the seeded project's | egress only | egress, and ingress from its own members, IPv4 and IPv6; still nothing open to every address |
| listing groups or rules, or creating a group, in a project that has no `default` yet (no port so far) | no `default` listed | the project's `default` is created first, as upstream: `?name=default` finds it |
| `GET /v2.0/security-group-rules` with `security_group_id`, `direction`, `protocol` and the other attribute filters | ignored: every rule you can see, for an administrator every project's | honoured, each repeatable: `openstack security group rule list <group>` lists that group's rules |
| deleting an unused `default` as a non-administrator | `204` | `409 SecurityGroupCannotRemoveDefault` |
| renaming `default` | `200` | `409 SecurityGroupCannotUpdateDefault`; its description still changes |
| creating a group named `default` (any case), or renaming one to it | `500` for `default` exactly, which the unique name refused a second time; another case, `Default` say, accepted | `409 SecurityGroupDefaultAlreadyExists` |
| a group name used twice in a project | `500` | `201`: names repeat, as upstream |
| a name several of your groups share, in server create, `addSecurityGroup` or `removeSecurityGroup` | — | `409 NoUniqueMatch`; `GET /v2.0/security-groups/{name}` answers `404`, list with `?name=` instead |
| floating-IP creates sent at the same time | could answer `500` | each `201`, with an address of its own |
| a floating IP on a port no router joins to its network, a port on a subnet without a gateway included | create `201`, update `400` | `404 ExternalGatewayForFloatingIPNotFound`, storing nothing |
| a second floating IP of one external network on a fixed IP | accepted | `409 FloatingIPPortAlreadyAssociated` |
| a floating IP on a network with no IPv4 subnet | an address of `192.0.2.0/24` | `400` |
| a floating IP's address | from `.100` up in the network's first subnet | the lowest free address of the pools of the network's IPv4 subnets; `400 ExternalIpAddressExhausted` when they are taken |
| a floating IP's `fixed_ip_address` that is not the port's; a taken `floating_ip_address` | accepted | `400`; `409 IpAddressAlreadyAllocated`. `subnet_id` and `floating_ip_address` are honoured |
| a floating IP's `floating_ip_address` chosen by a caller holding neither `admin` nor `manager` (`openstack floating ip create --floating-ip-address`) | honoured | `403 PolicyNotAuthorized`, as upstream: the address is an administrator's or the project manager's to choose. Lightstack seeds no `manager` role; create it and assign it on a project to give its holders the choice |
| a subnet's `allocation_pools` | ignored on create and update; reported as computed | stored, validated as upstream (`400 InvalidAllocationPool`, `400 OutOfBoundsAllocationPool`, `409 OverlappingAllocationPools`, `409 GatewayConflictWithAllocationPools`) and reported. Ports, DHCP ports, router gateways and floating IPs take their addresses from them. An external network's floating range is set through its pools |
| a subnet's `dns_nameservers` on create | stored as sent | each an IP address of the subnet's IP version, an IPv4 one without leading zeros, none twice, at most 5, as upstream; `400` otherwise, storing nothing. An update still ignores them |
| a requested fixed IP that is its subnet's network or broadcast address | a port ignored any requested address; an interface attach took it | `400 InvalidIpForSubnet`, on a port and an interface attach |
| `POST /v2.0/ports` with `fixed_ips` | ignored | honoured, as upstream |
| deleting a subnet a port or a floating IP has an address on | `204`, the port or floating IP keeping a dangling address | `409 SubnetInUse`; the network's DHCP port does not count |
| a router interface on a subnet the router already has, or on one without a gateway | `500` | `400`, storing nothing |
| a router interface on another project's subnet, a shared network's included, as a non-administrator; on the subnet of the router's gateway; or on a subnet overlapping one of its interfaces' | `200` | `400`, as upstream, storing nothing |
| a port, a router gateway's `external_fixed_ips` or a floating IP requesting its subnet's gateway address, held by nothing | ignored: none of the three allocated a requested address | allocated, as upstream's IPAM does; `409 IpAddressAlreadyAllocated` once something holds it. The pools still leave the gateway out |
| a router interface on a subnet whose gateway address a port holds, another router's interface say | `200`, two ports holding one address | `409 IpAddressAlreadyAllocated` |
| changing the `gateway_ip` of a subnet a router's gateway is on | the routers kept the previous default route | every such router's default route moves before the answer; when one cannot take it, `500` and the update is undone |
| a router's gateway | `external_gateway_info` as the request gave it; no address allocated | a port with `device_owner` `network:router_gateway` holding an address from the pools, or the one requested, reported in `external_gateway_info.external_fixed_ips`; requesting one is administrator-only (`403`), as upstream |
| `enable_snat` in a router's `external_gateway_info`, from a non-administrator, on create or update (`openstack router create`/`set` with `--enable-snat` or `--disable-snat`) | stored and applied, `false` sending the router's subnets out un-NATed | `403 PolicyNotAuthorized`, whatever the value, as upstream: an administrator's to set. A gateway without it masquerades, as before |
| a port forwarding on a floating IP no port uses | `400` ("floating IP must be associated with a router") | `201`, as upstream: the router is found through the internal port and recorded on the floating IP, which the last forwarding frees |
| a port forwarding on a floating IP a port uses; to an internal port with a floating IP of its own | `201` | `409 FloatingIPPortAlreadyAssociated`; `409 PortHasBindingFloatingIP`, as upstream. Free the floating IP first: `openstack floating ip unset --port` |
| giving a floating IP its port forwardings use a port | accepted | `409 FipInUseByPortForwarding`, as upstream |
| removing an interface, or clearing or changing a gateway, that a floating IP or one of its port forwardings goes through | accepted | `409 RouterInterfaceInUseByFloatingIP`; `409 RouterExternalGatewayInUseByFloatingIp` |
| deleting a router that a member's own port names as its device, with owner `network:router_gateway` | the member's port deleted with the router | the member's port stays: only the router's own gateway port goes |
| deleting a router's interface port with `DELETE /v2.0/ports/{id}`; an administrator deleting its gateway port | `204`, the router losing the interface and its floating IPs their path | `409 ServicePortInUse`, administrators included, as upstream. Remove them through the router: `openstack router remove subnet`, `openstack router unset --external-gateway` |
| ports | — | report `binding:host_id` to administrators; each network with DHCP has a port with `device_owner` `network:dhcp`, as upstream |
| another project's port naming a server in `device_id` | changed by the server's group actions, or vetoing them; listed in its groups; detached or deleted with it | left alone, as the server's addresses already left it: a server's ports are its project's |
| a `device_owner` starting `network:` on a port of another project's network, set by a non-administrator on create or update | stored | `403 PolicyNotAuthorized`, as upstream: only an administrator or the network's project gives a port a network's role |
| another project's ports on a shared network, for a non-administrator | listed and shown, with their addresses and servers | not visible, as upstream: a port is its project's and its network owner's to read; a marker naming one answers `404` |
| an administrator's Networking API listings | the administrator's own project's resources | every project's, narrowed by `project_id`/`tenant_id`, as upstream; a show by id reaches any project's resource |
| `project_id`/`tenant_id` in a create of a port, security group, subnet, router, floating IP, QoS policy, RBAC policy, trunk, metering label, subnet pool or address scope | ignored: the caller's project owned it | an administrator's sets the owner, as upstream; another project named by a member, the two spellings disagreeing, or a project that does not exist answer `400` |
| an administrator's update, delete or action on another project's resource by id | `404` | allowed, as upstream; a create may reference another project's resource by id. Names still resolve in your own project only |
| the message of a `409` `NetworkInUse`, `RouterInUse`, `GatewayIpInUse` or `SecurityGroupInUse` | `Cannot <operation>`, the reason in `detail` | upstream's: `Unable to complete operation on network <id>. There are one or more ports still in use on the network, id for these ports is: <ids>.`, `Router <id> has ports still attached: <ports>`, `Current gateway ip <ip> already in use by port <port>. Unable to update.`, `Security Group <id> in use.`; `detail` empty. A network's floating IPs and port-less gateways are named the same way |
| a port's create response | written from the request: no `project_id`, no `binding:host_id` for an administrator, `status` always `ACTIVE`, the timestamps the handler's | the port as its show reports it, read back after the create |
| a subnet's create and update responses | create: written from the request, with the handler's timestamps; update: no `created_at` or `updated_at` | the subnet as its show reports it, read back after the change |
| `addSecurityGroup`/`removeSecurityGroup` with a `name` of blanks only | `404` | `400`, as upstream ("Security group name cannot be empty"); a missing `name`, `400` "Security group not specified" |
| `POST /v2.0/subnets` with an IPv6 CIDR and `ip_version: 4`, or `ip_version: 5` | `201`: stored as given, an IPv6 range as an IPv4 DHCP subnet that crashed the network node's reconciliation | `400`, as upstream's `_validate_ip_version`; an absent `ip_version` is the CIDR's |
| one address requested twice in a port's `fixed_ips` or a gateway's `external_fixed_ips` | `201`/`200`, the address stored twice | `400` "Duplicate IP address"; two entries naming only a subnet get two addresses |
| a gateway update with `external_fixed_ips: []`, or naming only the subnet it has an address on | `200`, the address moved | `200`, the address kept, as upstream |
| a port forwarding's update to another internal port | checked the port's project and address only | checked as a create: `409 PortHasBindingFloatingIP`, `400` for a port the floating IP's router does not reach; a create to such a port `400` too |
| `PUT /v2.0/networks/{id}` unsetting `router:external` while a router's gateway is on it | `200` | `409 ExternalNetworkInUse`, as upstream |
| a trunk or a subport on another project's port, or a malformed subport id | `201`/`200`; the owner's own trunk on it then `500` | `404`; a malformed id `400` |
| a port update that answers `500` (its firewall change could not be applied) | its groups went back, its other fields stayed | all of it goes back, compare-and-set |
| `device_owner` changed into or out of `network:*` on a bound port | the port's chains changed at the next reconciliation pass | its node is converged before the answer, or `500` and undone |
| `POST /v2.0/ports` with a `network:*` `device_owner` | the port got `default`, or the groups given | no group, as upstream: a trusted port carries none |
| a rule with `remote_group_id: ""` | `404` (SQLite) or `500` (PostgreSQL) | `201`, no remote group, as upstream |
| the rule listing's `ethertype`, `protocol`, `remote_ip_prefix`, `port_range_min`/`_max` filters | compared as sent: `ipv4`, `TCP` or a bare address listed nothing | converted as upstream: any case, a prefix as netaddr prints it; a port that is not one `400`; `protocol=any` lists rules without one |
| a router interface on a subnet whose gateway a floating IP holds | `200`: the address held twice | `409 IpAddressAlreadyAllocated` |
| `add_router_interface` with `port_id` | `404 subnet` | adds the port as the interface, as upstream; `409 PortInUse`, `400` for no fixed IP, a second IPv4 subnet, a subnet the router has, or an IPv6 address on a network where the router has an IPv6 port already; a subnet and a port together `400`. Every fixed IP of the port is on the router's leg, and a removal by one of its subnets takes only that subnet off the port |
| an IPv6 subnet added by subnet to a router with an IPv6 interface port on its network | a second interface port | the subnet's gateway joins that port, as upstream |
| a floating IP's `fixed_ip_address` without a `port_id`; an update's non-string `fixed_ip_address` or `description` | ignored | `400`, as upstream |
| an allocation pool address with an IPv6 zone (`%eth0`) | stored and handed out | `400 InvalidAllocationPool` |
| the auto-allocated topology's network where the node coordinates VXLAN | `flat`, MTU 1500 | `vxlan`, MTU 1450, as a network create makes |
| deleting a rule while its group is deleted (PostgreSQL) | one of the two `500`, deadlocked | both complete: the rule's delete takes the group's lock first |

#### The real-mode layout: a clean break

Real mode moves to upstream's layout for a network node:

- One node, the **network node**, holds every router, each in a namespace `qrouter-<router id>`, and
  every network's DHCP and metadata, each in a namespace `qdhcp-<network id>`. Floating IPs, port
  forwardings and the routers' SNAT live in the routers' namespaces; the network node answers ARP for
  the routers' and floating addresses on its uplink, and no other node holds them. With VXLAN on,
  `neutron.network_node` (the chart's `neutron.networkNode`) names the network node and Lightstack
  refuses to start without it; without VXLAN the node is its own.
- Every port is firewalled on the node its guest runs on, both ways, as upstream's iptables driver:
  chains `ls-i`, `ls-o` and `ls-s` per port, built from its groups, remote groups resolved to their
  members' addresses. This needs the `br_netfilter` module and
  `net.bridge.bridge-nf-call-iptables` and `-ip6tables` at `1`: Lightstack sets them at start, and its
  readiness fails, naming `bridge-netfilter`, while they do not hold. The router namespaces' NAT rules
  need iptables' `comment` match (`xt_comment` with the legacy backend), the ports' chains its
  `physdev` match (`xt_physdev`).
- A guest's TAP whose port is gone — deleted while the guest runs — has its frames dropped both ways before
  any port's chains see them, those addressed to the node itself included, by two fixed chains, `ls-bound-in` and
  `ls-bound-out`, in both families; teardown removes them. Such a TAP used to reach every bound port on its bridge,
  checked only by the receiver's ingress.
- A rule with protocol `vrrp` (112) no longer fails the node's whole firewall commit: protocols are written by
  name exactly where iptables prints one, otherwise by number, and `gre`, `108`, `135` and ICMP type `255` alone
  are no longer rewritten on every pass.
- Requests waiting together on a node's firewall, a router or a network's DHCP share one convergence: many guests
  booting at once on one node no longer run out of the one-second wait and end in `ERROR`.
- The node-to-node call goes straight to the node's tunnel address, never through an `HTTP_PROXY` the
  environment names. `neutron.network_node` is read trimmed, and a node that is not the network node removes
  the routers and DHCP it holds only while the named node is active.
- `lightstack cleanup` bounds its removal of an older deployment's project namespaces at one second, a failure
  failing the purge.
- Guests reach metadata in their network's namespace, named by network and address. The host's own
  listener (`metadata.bind_address`) names no caller by its address any more; only `X-Instance-ID`, from
  loopback or with `metadata.trust_instance_header`, names an instance there.
- No bridge holds an address, no dnsmasq runs on the host, and the host carries no floating-IP NAT,
  floating addresses or filter chains of its own.

Nothing converts a host running the earlier layout: each node is reset before this release starts, as
"The migration squash" describes, and what it held is created again.

This release recognises only its own router namespaces, `qrouter-<router id>`. Once the earlier build's cleanup
has run, remove any of the earlier layout's that a node still holds, named `qrouter-` and the first 11
characters of the router's id:

```sh
ip netns list | awk '/^qrouter-/ && length($1) == 19 {print $1}' | xargs -r -n1 ip netns del
```

When it starts, this release removes once what a mark or a name makes Lightstack's of an earlier layout:
marked floating-IP NAT, the `LS-NSI-*` and `LS-SG-*` chains, bridge addresses, the per-bridge metadata DNAT,
host dnsmasq and Neutron's `tap-*` devices. It never touches an unmarked rule, which it cannot tell from an
operator's own, and no cleanup finds one whose record is gone: those of floating IPs and subnets deleted before
the upgrade stay. List them on each node with

```sh
iptables -t nat -S PREROUTING | grep -- '-j DNAT' | grep -v lightstack-fip
iptables -t nat -S OUTPUT | grep -- '-j DNAT' | grep -v lightstack-fip
iptables -t nat -S POSTROUTING | grep -- '-j MASQUERADE'
```

and remove the ones that are not yours.

Floating addresses must reach the network node's uplink: on a LAN the node's ARP answers do it; where
an underlay delivers only the addresses assigned to a node, allow the floating range for the network
node there.

#### Kubernetes and Compose

- `realMode.privileged` is gone: real mode always runs the pod, and the purge Job, privileged, since Kubernetes
  allows the bidirectional `/run/netns` mount to privileged containers only. Remove the key from your values;
  the schema refuses it (`additional properties 'privileged' not allowed`).
  The pod, and the teardown purge Job, mount the host's `/run/netns` with bidirectional propagation,
  so the routers' and networks' DHCP namespaces are the host's and outlive the pod. The pod also mounts
  `/lib/modules` read-only for `modprobe br_netfilter`; the purge Job does not.
- A multi-node release with `multiNode.vxlanEnabled: false` no longer renders: without VXLAN every node was its
  own network node and every change touching another node answered `500`. The chart's `neutron.networkNode`
  and VXLAN checks are skipped under `secrets.existingSecret`, whose configuration the chart never renders. On
  PostgreSQL, real mode no longer creates an empty `<hostStoragePath>/db`; on SQLite it creates the directory
  `database.url` names.
- The turnkey Compose (`scripts/deploy-turnkey.sh`) mounts the host's `/run/netns` and `/lib/modules` as the
  KVM file does, and creates `/run/netns` first: its routers' and networks' DHCP namespaces outlive the
  container.
- The KVM Compose file mounts `/run/netns:/run/netns:rshared` and `/lib/modules:/lib/modules:ro`. The
  host's `/run` must be a shared mount, as systemd makes it. Podman, unlike Docker, does not create a
  missing bind source: create `/run/netns` on the host first.
- Multi-node: name the network node. In the chart, `neutron.networkNode`, its Kubernetes node name;
  with VXLAN on, the chart refuses to render without it. In Lightstack's own configuration,
  `neutron.network_node`, its `LIGHTSTACK_NODE_NAME`, else its host name.

### The service catalog is no longer cached

With `cache.enabled: true`, Keystone kept each project's service catalog, as served to callers
addressing `LIGHTSTACK_ENDPOINT_HOST` (`localhost` when unset), in Redis for 24 hours, already
resolved, and nothing ever removed it. So for up to a day:

- a service or endpoint created or deleted, or a service changed, through the Identity API
  reached no token's catalog, although `openstack endpoint list` showed it;
- a restart with a different `LIGHTSTACK_ENDPOINT_SCHEME` (for example `tls.enabled` in the chart)
  or `glance.s3_endpoint` kept handing out the old URLs;
- a release whose migrations add or fix catalog rows shipped without clients seeing them.

The catalog is now read from the database on every token issue and validation. Every change above
shows in the next token, on every node. The cache still serves flavors, images and networks, so
`cache.enabled` keeps its meaning for them. This only matters where caching is enabled; it is off by
default in both `config/lightstack.yaml` and the chart.

Entries the previous version wrote (`service_catalog:<project>:<host>`) are never read again and
expire within 24 hours. There is no action to take. To drop them at once:

```bash
redis-cli --scan --pattern 'lightstack:service_catalog:*' | xargs -r redis-cli del
```

Adjust the prefix if `cache.key_prefix` is not the default.

The bundled compose stacks (`deployments/docker-compose.yml`, `deployments/docker-compose-sqlite.yml`)
no longer start a Redis or set `LIGHTSTACK_REDIS_URL` / `LIGHTSTACK_CACHE_ENABLED`. The binary never
read either variable, so those stacks never ran with the cache on. To use the cache, set `cache:` in
the configuration file.

### The usage reports follow upstream

`GET /v2.1/os-simple-tenant-usage` and `GET /v2.1/os-simple-tenant-usage/{project}` (Horizon's
Overview, `openstack usage list` and `openstack usage show`) now answer as Nova does:

- **Paging, from microversion 2.40.** `limit` (at most 1000) and `marker` are honoured, instances
  come in project-then-id order, and a full page carries `tenant_usage_links` /
  `tenant_usages_links`. Before, every request returned every instance, so Horizon's Overview paged
  forever once a project had an instance. Below 2.40 a report lists at most 1000 instances.
- **The window.** `start` and `end` are honoured. A report lists the instances launched before
  `end` and not terminated before `start`, deleted ones included. An instance that never launched is
  not listed. Without `start` and `end` the window is the time of the request.
- **The figures.** `hours` is the time inside the window. `total_vcpus_usage`,
  `total_memory_mb_usage` and `total_local_gb_usage` are vCPU-, MB- and GB-**hours**, no longer plain
  sums. `flavor` is the flavor's name, `started_at` the launch time, `ended_at` the termination time
  and `state` the lower-case VM state (`active`, `stopped`, …, `terminated`).
- **Shapes.** One project's report with nothing in the window answers `{"tenant_usage": {}}`.
  The every-project report lists each project's instances only with `detailed=1`.
- **Refusals (`400`).** A window that is not in upstream's formats (`2026-12-08T10:00:00`,
  optionally with up to six fractional digits, or `2026-12-08 10:00:00.0`), so also any value with
  `Z` or an offset; `start` not before `end`; a negative or non-numeric `limit`; a marker naming no
  instance; and, from 2.75, any query parameter the report does not know.

Deleted instances are kept for the reports in a new table, `deleted_instances`, written when an
instance is deleted and removed with the action records after `nova.instance_action_retention`
(90 days by default). Instances deleted before the upgrade left nothing behind: they are missing
from reports of windows that include them, and their ids are unknown markers.

On PostgreSQL, launch times are now written in UTC. A launch time written earlier on a host whose
zone is not UTC is off by that zone's offset. Containers run in UTC, so the chart and the compose
stacks are not affected.

There is no setting to keep the old figures. A script that read the totals as plain sums of vCPUs,
memory and disk has to divide by hours, or read the instances' `vcpus`, `memory_mb` and `local_gb`.

### Deleting a project keeps its resources

Deleting a project (`openstack project delete`, Identity → Projects in Horizon, `DELETE /v3/projects/{id}`)
now removes the project, its role assignments and its credentials, and nothing else, as Keystone does
upstream. Before, the database's cascade also removed the records of the project's servers, server
groups, networks, subnets, ports, routers, floating IPs, port forwardings, security groups, subnet pools,
address scopes, volumes, snapshots, volume groups and quotas, and cleared its images' owner:
- in real mode the guests, their network plumbing and their disks kept running or stayed on disk,
  with nothing left that knew them;
- their usage vanished from the reports;
- other projects lost their ports on any network the deleted project owned.

Now those resources stay, still carrying the deleted project's id. An administrator lists them like
any project's (`openstack server list --all-projects`, `openstack server group list --all-projects`,
`openstack network list`, `openstack volume list --all-projects`,
`openstack volume snapshot list --all-projects`, `openstack volume group list --all-projects`), finds the
ones whose project no longer exists by comparing with `openstack project list`, and deletes them by id
through their service, which tears down what they run and records what they used. The project's
compute quotas go with `DELETE /v2.1/os-quota-sets/<project id>`; `openstack quota delete` looks the
project up first, so it cannot name a deleted one, as against upstream. Delete a project's servers,
volumes and networks first if they should go with it.

A token scoped to a project stops working once the project is deleted or disabled: every service
answers `401`, as upstream's. Before, it kept working until it expired, and could create resources in a
project that no longer existed.

Going back to the previous release is refused while such a resource exists: the down migration cannot
point a resource at a project that no longer exists. `lightstack-migrate down` then fails naming the
reference, changes nothing, and leaves the database marked dirty at version 1. To roll back:
1. run `lightstack-migrate force 2` to mark the database clean again, since its schema is unchanged;
2. delete the resources of deleted projects;
3. run `lightstack-migrate down` again.

### OpenStack release: `api_version`

Lightstack no longer targets OpenStack Flamingo (2025.2). It serves the two newest stable releases,
and the new top-level setting `api_version` chooses which:

| `api_version` | OpenStack release |
|---|---|
| `actual` (default) | 2026.2 Hibiscus |
| `previous` | 2026.1 Gazpacho |

- **Nothing to do for the default.** A configuration without the setting serves `actual`.
- **To serve the previous release**, set `api_version: previous`, or `LIGHTSTACK_API_VERSION=previous`
  in the environment, or the chart value `apiVersion: previous`. The chart passes `apiVersion` to its
  pods as `LIGHTSTACK_API_VERSION`, so under `secrets.existingSecret` it overrides your file's
  `api_version`; it refuses `LIGHTSTACK_API_VERSION` in `extraEnv`.
- **An unknown value stops startup**: `api_version "<value>" is not valid; accepted values: actual,
  previous`. Check a configuration that already carries the key for a misspelling.
- **Switching needs no migration.** The database is the same for both values; change the setting and
  restart. Every node of a multi-node deployment uses the same value.
- **One visible change:** Block Storage's root version document (`GET :8776/`) now advertises maximum
  `3.71`, as its `/v3` document already did. Before, it said `3.70`. Every other version document is
  unchanged in this release; each service's values for Hibiscus and Gazpacho arrive with that
  service's own changes.

### Identity: `GET /v3/application_credentials/{id}` is gone

No OpenStack release has this path; Lightstack did. It now answers `404` under both `api_version`
values. Read an application credential where upstream serves it:
`GET /v3/users/{user_id}/application_credentials/{id}`. The OpenStack CLI, gophercloud, Terraform and
Horizon already use that form.

### Identity: revoking a token ends what was derived from it (`actual`)

Under `api_version: actual` (Hibiscus), `DELETE /v3/auth/tokens` (`openstack token revoke`) revokes
the token **and every token obtained from it** with the `token` method — rescoped tokens, directly
or in a chain. To revoke the one token only, as before, send `?cascade=false`. Under `previous`
nothing changes.

Also under `actual`, `DELETE /v3/users/{user_id}/tokens` ends every session of a user: the user
themselves or an administrator may call it. It is the only way to end every session at once; a
password change still revokes nothing.

Every token body now carries `audit_ids` (`[own]`, or `[own, root]`), the `/v3/s3tokens` and
`/v3/ec2tokens` answers included, under both values. Clients ignore what they do not read.

On a multi-node deployment, chain and user revocations compare each token's issue instant with the
revocation's, each read from its own node's clock, as upstream does. Keep the nodes' clocks
synchronised (NTP). Revoking a single token does not depend on clocks.

### Identity: a credential update takes `blob` only

`PATCH /v3/credentials/{id}` accepts `{"credential": {"blob": "…"}}` and nothing else, under both
values, as Gazpacho and Hibiscus do. A body that also names `type`, `user_id`, `project_id` or any
other key is refused with `400` naming them — before, Lightstack updated the blob and silently
dropped the rest. The body is checked before authorization, so an invalid body answers `400` even to
a caller who may not update the credential.

`openstack credential set` sends `type` with the blob (python-openstackclient 10.4.0 requires
`--user`, `--type` and `--data`) and is therefore refused, `('type' was unexpected)`, as against
upstream. To change a credential's secret, send the `PATCH` with `blob` alone; to change anything
else, delete the credential and create it again.

### Image: the release's version list, and the paths upstream serves

`GET /` and `GET /v2` now present the selected release: under `actual` (Hibiscus) 19 versions with
`v2.18` CURRENT, under `previous` (Gazpacho) 18 with `v2.17` CURRENT — upstream's lists for an image
cache and multiple stores. Before, both answered a single `v2.9`.

Seven Lightstack-only paths, which no OpenStack release serves, move to upstream's under both
values; the old ones answer as upstream's router does (`404`, or `405` with `Allow`):

| Old path | New path |
|---|---|
| `GET /v2/cache/images` | `GET /v2/cache` |
| `DELETE /v2/cache/images` | `DELETE /v2/cache` (`x-image-cache-clear-target`: `cache`, `queue` or empty) |
| `PUT /v2/cache/images/{id}` | `PUT /v2/cache/{id}` (the image must be active; `400` otherwise) |
| `DELETE /v2/cache/images/{id}` | `DELETE /v2/cache/{id}` |
| `GET /v2/stores` | `GET /v2/info/stores` (`"default": "true"`, a string, on the first store) |
| `GET /v2/stores/info` | `GET /v2/info/stores/detail` (administrators and the `service` role) |
| `GET /v2/images/{id}/import` | `GET /v2/info/import` |

`GET /v2/cache` answers upstream's body: `cached_images` with `image_id`, `hits`, `last_accessed` and
`last_modified` in **epoch seconds** (numbers; they were date strings), `size`, and `queued_images`.
`openstack cached image list`, `queue`, `delete` and `clear` now work. `POST /v2/images/{id}/stage`
answers `405`; stage with `PUT`, as every client does.

Under `actual` only: `POST /v2/cache/clean` (uncache images no longer active), `POST /v2/cache/prune`
(uncache the oldest while the cache exceeds 10 GiB), `GET /v2/cache/nodes/{id}` (`409`: the cache has
no nodes behind it), `?prefer=<store>,…` on `GET /v2/images/{id}/file`, and `400` "Client
disconnected during chunked upload." for an upload its client cuts short.

### Image: a `web-download` import fetches its source

`POST /v2/images/{id}/import` with `web-download` used to mark the image `active` without fetching
anything. It now fetches the URI and stores what it reads, under both values, held to upstream's
import filter: `http` or `https` on port 80 or 443, no loopback or link-local destination, no IP in
an encoded form, every redirect checked by the same rules, every connection made only to an address
that passed. Lightstack also refuses `0.0.0.0` and `::`, which upstream accepts and Linux connects
to the local host. At most 10 GiB is read, with or without `Content-Length`, and the stored bytes are
the bytes the source sent.

The answer, `202`, comes once the fetch has ended — the image `active`, or back in `queued` after a
failed fetch — where upstream answers at once and fetches in the background (Lightstack runs no
background workers). A long fetch keeps the request open as long as it takes; a client that stops
waiting does not cancel it, and the image still ends `active`. An `import` task's
`import_from` is held to the same rules, with upstream's `400` messages.

### Image: `POST /v2/images/{id}/import` checks the request as upstream does

An import used to make any image `active` for any method name other than `web-download`, whatever its
status. It now checks the request in upstream's order, under both values, and changes nothing when it
refuses. A missing `method` or `name` answers `400`, and so does a method other than `glance-direct`
and `web-download` ("Unknown import method name '<name>'."), before the image is looked up. Then an
`active` image answers `409`; `glance-direct` needs a staged image (`PUT …/stage` first, status
`uploading`), `web-download` a `queued` one, and both a container and a disk format, each refused with
upstream's `409`. A `killed` image is never made `active` by an import.

### Image: an upload or import whose process stopped ends `killed`

An image a Lightstack process left in `saving` (upload) or `importing` (`web-download`) because the
process stopped used to stay there. Its node now sets it to `killed`, upstream's status for a failed
upload, once the process's liveness has gone stale — within two minutes, while a Lightstack process
runs on that node. Delete the image, which reclaims its partial data, and create it again. Block
Storage and Image now share one reservation owner per process (`reservation_owners`); nothing to do.

### Roles: every service checks upstream's personas

Each service now decides who may call what as its upstream does by default, under both `api_version`
values. The roles a caller holds are read as upstream reads them:

- **A role includes the roles below it**: `admin` → `manager` → `member` → `reader`. Tokens list every
  role a user holds that way (an `admin` token lists `admin`, `manager`, `member` and `reader`), in the
  token bodies and in the `/v3/s3tokens` and `/v3/ec2tokens` answers too. Role assignments and
  `GET /v3/role_assignments` still show what was assigned.
- **A token's roles are read again at every validation**: the user's current assignments on the
  token's project, with the roles they imply. A removed role stops authorizing at once and an added
  one works at once, in every service; before, a token kept the roles it was issued with until it
  expired. A project-scoped token whose user holds no role on its project any more is refused: `401`
  from every service and on re-scope, `404` "Could not find token" on `GET /v3/auth/tokens` (it
  answered `200` with no roles). `/v3/s3tokens` also refuses a project whose domain is disabled or
  deleted (`401`). Issuing a token scoped to a project the user holds no role on answers `401` "The
  request you have made requires authentication." (it answered `403` "user has no roles on this
  project"), as upstream's single scope check; a re-scope refusal no longer names the user and
  project.
- **`manager` is seeded** beside `admin`, `member` and `reader` by the release migration. A database
  that already has a role named `manager` keeps it.
- **A reader can read and nothing else** in Compute, Network, Image and Identity: every create, update,
  delete and action answers `403`, and an image's data may no longer be downloaded (`download_image`
  needs `member`). Block Storage does the same under `actual` only; under `previous` it keeps
  Gazpacho's defaults, where any role on the project may still write.
- **A user holding only roles you defined yourself** (none of the four above) is refused, as by
  upstream's defaults. Assign `reader` or `member` as well.
- **Operations upstream gives to a manager or an administrator are closed to members.** Compute:
  `migrate`, `os-migrateLive`, a server's migrations (list, delete, `force_complete`) and
  `GET /os-migrations` for the caller's own project need `manager`; server diagnostics,
  `os-availability-zone/detail`, `shelveOffload` and `GET /servers/{id}/migrations/{m}` need `admin`,
  and so does naming a `host` in a migration. Network: QoS policy and bandwidth-limit rule writes and
  metering label and rule writes need `manager`; another project's quota show and defaults need
  `manager`, its details `admin`; agents and IP availability are `admin` (IP availability also the
  `service` role) — others list nothing and get `404` on a show. Image: metadef namespace writes and
  the tasks API need `admin`. Block Storage: `os-force_detach`, `GET /v3/qos-specs[/{id}]`,
  `GET /v3[/{project_id}]/os-services` and a type's access list need `admin` under both values.
- **Fields have their own rules**, as upstream's: among them a port's `mac_address`, `binding:host_id`
  and `fixed_ips`, a network's `shared` and `router:external`, a router's `ha`, `distributed` and
  gateway, subnet-pool and address-scope `shared`, a wildcard RBAC policy, a floating IP's address, an
  image's `public` or `community` visibility, and a server booted from a zero-disk flavor or on an
  external network.
- **`?all_tenants` from a non-administrator is refused** (`403` naming
  `os_compute_api:servers:index:get_all_tenants` or `…:detail:get_all_tenants`); it used to be
  ignored. `all_tenants=false` is accepted.
- **Refusals carry upstream's text**: Block Storage and Compute "Policy doesn't allow <rule> to be
  performed.", Network "rule:<rule> is disallowed by policy" (a refused show is a bare `404`), Image "You
  are not authorized to complete <rule> action.", Identity "You are not authorized to perform the
  requested action: <rule>.". A script matching Lightstack's old texts must match these.
- **Network's router-interface and trunk-subport actions need `member`** on the router's or trunk's
  project. Upstream's served stack never checks these rules, so there a reader may call them;
  Lightstack keeps the rule (constitution register entry 9).

### Identity: what changes with the personas

- A user may no longer update their own user record (`PATCH /v3/users/{id}`): it is administrator-only,
  as upstream. Password changes stay with `POST /v3/users/{id}/password`.
- Validating or revoking a token (`GET`, `DELETE /v3/auth/tokens`) needs a caller token in
  `X-Auth-Token`. A subject token that does not validate answers `404` "Could not find token:
  requested." (was `401`).
- A project's or domain's members may show it.
- `POST /v3/users/{id}/password` answers `401` for a user that does not exist or a malformed id (was
  `404`), and "The request you have made requires authentication." for a wrong original password; an
  invalid body answers `400` before the user is looked up.
- EC2 credentials: under a URL user that does not exist, `GET` and `DELETE` answer `404` "Could not
  find user: <id>."; a non-administrator's create keeps the `tenant_id` it names (it was replaced by
  the token's project), and the credential authenticates only while its user holds a role there.
- `/v3/s3tokens` and `/v3/ec2tokens` need a caller token holding `admin` or `service`, as upstream's
  `service_or_admin`. Ceph RGW already calls them as its `rgw_keystone_admin_*` user; another caller
  needs one of the two roles.
- A credential update's schema `400` reads "Invalid input for field/attribute <field>. Value:
  <value>. <message>", keystone's validator form, `<field>` the last key of the failing path (`blob`,
  `credential`); it read "Invalid input for field '<path>': <message>". A mistyped value is written on
  one line with Python's separators (`{"b": 1, "a": [2, "x"]}`); it was echoed byte for byte.
- An EC2 credential's `links.self` is absolute, on Identity's base URL; it was a relative path.
- `POST /v3/services` with a `type` alone succeeds a second time (it answered `500`): the release
  migration drops the `services` table's unique key on (`type`, `name`), as upstream's table has none.
  A service without a name has no `name` key (it rendered `""`), and every service body carries
  `links.self`. A development database created at an earlier state of this release must be recreated.
- `GET /` on the identity port links `/v3` on the host the request addressed (`LIGHTSTACK_ENDPOINT_HOST`
  only when it carries none), as every other version document; it named
  `http://localhost:<port>/v3` whatever the host. Identity's self links name the port it listens on.
- A password change answers `401` "The account is disabled for user: <id>." for a disabled user, after
  its original password matched. A password change, and an administrator's `PATCH /v3/users/{id}`
  setting `password` or `enabled: false`, end every token the user holds, as upstream.
- An Identity request whose body fails validation answers `400` before the policy (a non-administrator
  got `403`).
- `GET /v3/roles?domain_id=…`, `POST /v3/roles` with a `domain_id` and
  `GET /v3/role_assignments?include_subtree` check `identity:list_domain_roles`,
  `identity:create_domain_role` and `identity:list_role_assignments_for_tree` (administrators).
  `include_subtree` without `scope.project.id` answers `400`.
- A grant naming a missing or malformed role, user and project answers the first in upstream's order:
  role, user, project (a malformed id was named in path order). Revoking a grant with a malformed user
  id answers a non-administrator `403`, the rule first, and an administrator `404` for the role
  assignment.
- An application credential created with `roles` also carries every role they imply (`member` adds
  `reader`), and the creator's token must hold each of them, as upstream. One created without `roles`
  takes the token's roles, which already include them.

### Compute: what changes with the personas

- A non-administrator, manager included, reads `source_node` and `dest_node` as `null` in
  `/os-migrations` and `/servers/{id}/migrations`.
- A server create with a zero-disk flavor and an image-backed root disk answers `403` "Only
  volume-backed servers are allowed for flavors with zero disk." to non-administrators; so do a resize
  of an image-backed server already on such a flavor onto another and a rebuild of one whose flavor has
  `disk` 0 (`os_compute_api:servers:create:zero_disk_flavor`). Booting from a volume is unaffected.
- Resizing an image-backed server from a flavor with disk onto one with `disk` 0 answers `400`
  "Server disk was unable to be resized because: Resize to zero disk flavor is not allowed." to every
  caller, administrators included (a member got `403`, an administrator `202`). A resize to a flavor
  that does not exist answers `400` "Flavor <ref> could not be found." (was `404`).
- Every server action's body is checked against upstream's schema for that action before the policy
  and the server lookup: a malformed body answers `400` to every caller (it answered `403` or `404`
  first). Among the visible effects: `os-resetState` accepts `active` and `error` only, case-sensitive;
  an empty `addSecurityGroup`/`removeSecurityGroup` name answers the schema's message;
  `os-getVNCConsole`, `os-getSPICEConsole` and `os-getSerialConsole` need a `type` of their own list
  and no other key (a VNC request without `type` was served as `novnc`); `createBackup`'s `rotation`
  and the `host` of `evacuate`, `migrate` and `os-migrateLive` are checked against upstream's
  patterns; `resize` accepts an integer `flavorRef`.
- `os-getConsoleOutput` honours `length`: the last `length` lines, `0` an empty output; a value that
  is not an integer, or below `-1`, answers `400`.
- `GET /servers` and `/servers/detail` check their query filters before `?all_tenants`:
  `?all_tenants=1&changes-since=garbage` answers `400` to a non-administrator (it answered `403`).
- An action refused before its work begins — by its body, the policy, the lookup or the server's
  state — leaves no `os-instance-actions` record; a failure of the work itself is recorded, as
  upstream. A refusal a handler made itself, such as the zero-disk rule's, was recorded.
- `POST /servers/{id}/remote-consoles` below microversion 2.6 answers `404`, as upstream; it was
  served.
- A server group delete with an id that is not a UUID answers `404` (it was `500` on PostgreSQL).
- `POST /servers/{id}/remote-consoles` checks its body against upstream's schema before the server is
  looked up: a protocol or type outside upstream's list for the requested microversion, a missing or
  extra key, or a mistyped value answers `400` with upstream's validation message ("Invalid input for
  field/attribute protocol. Value: foo. 'foo' is not one of […]"). A console this deployment does not
  serve answers `400` only after the lookup (`404`) and the policy (`403`).
- A per-server migration id that is not a UUID answers `404` (it was `500` on PostgreSQL). Migration
  records with empty columns are listed and shown with those values `null`; they were left out of the
  lists and answered `500` on show.
- `os-getVNCConsole`, `os-getSPICEConsole`, `os-getRDPConsole` and `os-getSerialConsole` exist at
  microversions 2.1–2.5 only, as upstream; later microversions use `POST /servers/{id}/remote-consoles`.
  A request without a microversion header is served at the maximum, so it gets `404` too (raw `curl`,
  scripts that never send one); send `X-OpenStack-Nova-API-Version: 2.5` to keep the old action.
- `os-resetNetwork` is gone: `400` "There is no such action: os-resetNetwork".
- Every Compute request body is checked against upstream's schema before the policy and the lookup —
  server create and update, metadata, tags, flavors and extra specs, key pairs, server groups,
  volume and interface attachments, quota-set updates, aggregates, and the flavor, aggregate and
  migration actions — so a malformed body is `400` with Nova's validator text for every caller (it
  answered `403`, `404` or "invalid request body"). Values the schemas allow are accepted where the
  handlers refused them: numeric strings in quota sets and flavors, string booleans. A quota-set
  update naming an unknown key answers `400`; it was stored. Interface attach takes upstream's
  `fixed_ips: [{"ip_address": …}]`; the Lightstack-only `fixed_ip` answers `400`. A rule on a server
  group whose policy is not `anti-affinity` answers "Only anti-affinity policy supports rules.".
- The server listings check their query (`name` and `ip` as regular expressions, `changes-since` as a
  time) before the `servers:index`/`servers:detail` rule: "Invalid input for query parameters name.
  Value: (. '(' is not a 'regex'"; it read "Invalid field value". An `all_tenants` or `locked` value
  that is not a boolean answers `400` "Invalid input received: Unrecognized value '<v>', acceptable
  values are: …"; it was read as false.
- A non-administrator's listing honours `locked` from microversion 2.73 and `user_id`, `key_name`,
  `task_state`, `power_state` from 2.83, as upstream; they were ignored at every microversion.
- `createBackup` honours `rotation` (`0` keeps none); every backup kept 7.
- `createImage`, `createBackup` and `rebuild` check `metadata` (keys
  `^[a-zA-Z0-9-_:. ]{1,255}$`, string values up to 255 characters) and rebuild's `description`,
  `hostname`, `key_name`, `user_data` and `trusted_image_certificates` as upstream; a snapshot's
  metadata is stored in the image's properties (it was lost).
- A numeric string under a schema's `minimum` or `maximum` is refused (`{"length": "-2"}` answers
  `400`), and an integral number such as `10.0` counts as an integer, as Nova's validator.
- `os-getConsoleOutput` strips control characters other than tab and newline, as upstream.
- Server groups, migrations, aggregates and a deleted server's action history are found by any form
  of their UUID (upper case, braced, `urn:uuid:`); they answered `404`, or `500` on PostgreSQL.

### Network: what changes with the personas

- A port's `mac_address` is honoured on create and update; it was ignored and a MAC generated.
  Every form netaddr parses is accepted (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `a:b:c:d:e:f`,
  `aabb.ccdd.eeff`, `aabbcc:ddeeff`, twelve bare hex digits, …) and stored as `aa:bb:cc:dd:ee:ff`.
  Refusals: `400` for an invalid MAC, `403` by its rule, `409` `MacAddressInUse`, `PortBound` or
  `UnsupportedPortDeviceOwner`.
- A caller holding the `service` role reaches every project's Networking resources wherever
  upstream's rules grant `service` — shows, updates, and the network, subnet and port lists — and may
  name `project_id` on a create, as an administrator may; it reached its own project's only. Its
  other lists (routers, floating IPs, security groups, QoS policies, …) keep only what their rule
  grants it, as upstream's. What upstream decides on the administrator alone (another project's
  auto-allocated topology, for one) stays the administrator's.
- Associating a floating IP with a port the caller can read but another project owns answers `400`
  "Bad floatingip request: Cannot process floating IP association with Port <id>, since that port is
  owned by a different project." (it answered `404`); a port the caller cannot read stays `404`.
- `GET /v2.0/ports?mac_address=` finds a port by any MAC form netaddr parses, as the port's own
  `mac_address`; an invalid MAC's refusal quotes the converted value (`'ff:ff:ff:ff:ff:ff'`).
- A security-group listing naming `project_id` ensures that project's `default` group for a caller
  passing `create_default_security_group` (administrator, `service`, or a reader of that project), as
  upstream; a service ensured its own project's.
- An administrator naming `project_id` on a create may write it in any form a UUID parses from
  (braced, `urn:uuid:`, without dashes); it is stored canonical.
- An id that is not a UUID answers `404` on PostgreSQL for a bandwidth-limit rule, an address scope
  show, a QoS policy show and a port forwarding show; it answered `500`.
- A port's `binding:host_id` is honoured on create and update for an administrator or the `service`
  role. A host that is not a Lightstack node is stored; the port reports `binding:vif_type`
  `binding_failed` and status `DOWN`, and no node applies its firewall until the host becomes a node.
  `binding:vif_type` (`unbound`, `bridge`, `binding_failed`) is shown to administrators and the
  `service` role, and `GET /v2.0/ports?status=` filters on the reported status.
- `allowed_address_pairs` answers `400` "Unrecognized attribute(s) 'allowed_address_pairs'"; it was
  silently dropped. The extension is not advertised.
- A router's `ha` and `distributed` are administrator-only on create and hidden from others' reads.
- An update or delete of a resource the caller can read but not change — another project's shared or
  external network, a subnet on one, a shared QoS policy, address scope or subnet pool, another
  project's port on the caller's network — answers `403 PolicyNotAuthorized` "rule:<action> is
  disallowed by policy", not `404`. A network's owner may delete another project's port on it.
- Another project's shared address scopes are listed and shown.
- Another project's shared metering label, and its rules, are no longer listed to non-administrators;
  its show answers `404 MeteringLabelNotFound`.
- A missing QoS bandwidth-limit rule answers `QosRuleNotFound`.
- `…/auto-allocated-topology/{project_id}` acts on the project it names; it used to act on the
  caller's own whatever the path said. Naming another project is an administrator's (`403`
  `NotAuthorized` for anyone else), and the project must exist (`400` "invalid project_id"). `None`
  names the caller's own project, as upstream.
- An RBAC policy's `target_tenant` must be a project id or `*`; anything else answers `400`
  `InvalidInput`. A wildcard policy is stored on PostgreSQL now (it answered `500`): the release
  migration makes `rbac_policies.target_tenant` a `varchar(255)`. On SQLite it gains the same
  255-character limit. A development database created at an earlier state of this release must be
  recreated.

### Image: what changes with the personas

- Only an administrator makes an image `public`, on create or `PATCH` (`403` `publicize_image`);
  `community` needs `member` of the image's owner (`403` `communitize_image`). A visibility refusal
  answers `403`, never `404`.
- `POST /v2/images` accepts `owner`: an administrator creates the image for that project; anyone else
  naming another project answers `403` "You are not permitted to create images owned by '<owner>'";
  an administrator's `owner` that is not a project id answers `400`. A non-administrator's
  `PATCH` of `/owner` answers `403` "Owner can't be updated by non admin." whatever the value.
  An `owner` of `null` creates an ownerless image for an administrator (it was owned by the caller's
  project) and answers anyone else `403` "…owned by 'None'"; an administrator's `PATCH` setting
  `/owner` to `null` makes the image ownerless (it answered `400`).
- `GET /v2/images`, `POST /v2/images` and `POST /v2/metadefs/namespaces` check the query or body
  before the policy: an invalid one answers `400`, not `403` — an `owner` over 255 characters
  included.
- Image bodies render `owner` in create, list and show (`null` for none), and the image schema lists
  it; list entries also carry `checksum`.
- A private image without an owner is hidden from non-administrators: show, download and writes
  answer `404`, and Compute and Block Storage refuse to boot a server or create a volume from it.
- `deactivate` acts on an `active` image only and `reactivate` on a `deactivated` one only. An image
  already in the target status answers `204` with nothing changed; any other status `403` "Not
  allowed to deactivate image in status '<status>'" (or `reactivate`). Both set the status from any
  status before, so reactivating a `queued` image made it `active` without data.
- Image members: a create without `member` answers `400` "Member to be added not specified", an
  empty or `null` one `400` "Member can't be empty", a member already added `409` "Member <m> is
  duplicated for image <id>" (it answered `500`). An update without `status` answers `400` before the
  lookup; an invalid status answers `400` only after the policy, as upstream (it came first).
- A refused metadef namespace list or resource-type list answers a bare `404`, as upstream; it
  answered `403`.
- A metadef namespace created without `owner` belongs to the caller's project (it stored `""`). An
  update that omits `visibility` sets it `private`, and one that omits `owner` sets the caller's
  project. A `visibility` other than `public` or `private` answers `400` before the policy. A
  resource-type association without a `prefix` renders none (it rendered `""`).
- A metadef namespace show of a missing namespace answers "Metadata definition namespace=<ns> was not
  found.", as upstream.
- `DELETE /v2/images/{id}/tags/{tag}` of a tag the image does not carry answers `404` (was `204`).
- An administrator may download a deactivated image (it answered `409`); others still get `403`.
- A non-administrator lists only their own and public metadef namespaces; another project's private
  namespace answers `404` "Namespace <ns> not found" to `PUT` and `DELETE`.
- Deleting a `protected` metadef namespace answers `403` "Metadata definition namespace <ns> is
  protected and cannot be deleted.", administrators included; it was deleted.
- `PUT /v2/metadefs/namespaces/{ns}` requires `namespace` (`400` "Provided object does not match
  schema 'namespace': 'namespace' is a required property", before the lookup) and renames the
  namespace to it, its resource-type associations with it; a name already taken answers `409`
  "Invalid update. It would result in a duplicate metadata definition namespace with the same name of
  <name>". The field used to be ignored.
- The metadef namespace list renders each namespace's `resource_type_associations`.
- An image member is found whatever the case and dashes of its id in the path (`GET`, `PUT`,
  `DELETE …/members/{member_id}`), as the member list already matched; it answered `404`.

### Action routes: upstream's `400`s

Every Compute and Block Storage `…/action` route reads the body as upstream's dispatcher does, before
the resource is looked up and before any policy. A body that is not JSON, or whose length is not 1
(`{}`, two keys, `[]`), answers `400` "Malformed request body". A one-element array, a one-character
string, a number, `true`, `false` or `null` answers `404` "The resource could not be found.". A key the
route does not serve answers `400` "There is no such action: <key>"; Block Storage adds ". Verify the
request body and Content-Type header and try again." Block Storage answers an empty body, or one sent
without a Content-Type, with that text for the key `None`. The old texts ("invalid request body",
"unknown action", "exactly one action per request") are gone.

### Compute, Block Storage and Identity: request bodies over 114688 bytes

Every Compute, Block Storage and Identity request whose body is larger than 114688 bytes (112 KiB,
oslo's `max_request_body_size` default) answers `413`, as upstream's `sizelimit` filter does. A
`Content-Length` over the limit is refused before authentication, with "Request is too large. Larger
than max_request_body_size (%s).", the `%s` literal as upstream's reaches clients. A body without one
is refused when it is read, after authentication — a request without a valid token answers `401` —
with "Request is too large. Larger than 114688."; Identity's routes that need no token
(`POST /v3/auth/tokens`, the password change) read it at once. Before, no body had a limit.

### Block Storage: paths, bodies and quota

- **Removed**, under both values: `PATCH /v3[/{project_id}]/volumes/{id}` and `…/snapshots/{id}` (use
  `PUT`), and the eight `/v3[/{project_id}]/quota-sets/…` routes (use `os-quota-sets`). They answer
  `404`. Block Storage never answers `405`: a method a served path does not route answers `404`
  `itemNotFound`.
- **Restore moved** to `POST /v3/backups/{id}/restore`, upstream's path. `{"restore": …}` on
  `…/backups/{id}/action` answers `400` "There is no such action: restore. …"; that route serves no
  keys. The body is checked before the backup is looked up, as upstream's schema checks it: an unknown
  key, a wrong type, a `name` over 255 characters or a `volume_id` that is not a UUID answers `400`
  (a non-UUID id answered `404`, a non-string one was ignored). The answer adds `volume_name`; a new
  volume restored without a name is called `restore_backup_<backup id>` (was `restored-from-<8>`).
  Restore checks what upstream checks, `400`: "Invalid backup: Backup status must be available",
  "Invalid volume: Volume to be restored to must be available", "Invalid volume: volume size <n> is
  too small to restore backup of size <m>.".
- **Added**: `PUT /v3/{project_id}/volumes/{id}` (only the flat path was served) and
  `PUT /v3[/{project_id}]/snapshots/{id}/metadata`, which replaces a snapshot's metadata.
- **Snapshot metadata** follows Gazpacho:
  - `POST …/snapshots/{id}/metadata` merges into the stored metadata; it replaced all of it before. To
    replace all, use the new `PUT …/metadata`.
  - Bodies are checked against upstream's schema: keys `^[a-zA-Z0-9-_:. ]{1,255}$` (no `/`), string
    values of at most 255 characters, `meta` with exactly one key. A refused body answers `400` with
    upstream's message and changes nothing (a 256-character key answered `500`; `POST {}` wiped the
    metadata).
  - `PUT …/metadata/{key}` whose `meta` does not name the URL's key answers `400` "Request body and
    URI mismatch".
  - `DELETE …/metadata/{key}` answers `200` (was `204`). A key the snapshot does not hold answers
    `404` "Snapshot <id> has no metadata with key <key>." on `GET` and `DELETE`.
- **Quota**: a request that would push a resource's usage above `2147483647` answers `413` "Quota usage
  would overflow for resources: […]", unlimited quotas included; a server booted from a new volume answers it
  with Compute's quota refusal (`403`), not `503`. A volume create's `size` or `os-extend`'s `new_size` above
  `2147483647` answers `400` "Invalid input for field/attribute <field>. Value: <value>. <value> is greater than the
  maximum of 2147483647" before any quota is read. Every Block Storage quota refusal carries `Retry-After: 0`, as
  upstream's.
- **Message and time formats**: a `400` quotes unexpected keys as Python does (`'force' was
  unexpected`, was `"force"`) and a value in JSON on one line with Python's separators
  (`{"x": 1, "a": 2}`); a string value appears bare, as Python's `str` prints it (`Value: abc.`, was
  `Value: "abc".`). Backup, group and transfer bodies and the manage answers write `created_at` and
  `updated_at` as `2026-12-22T12:03:13.000000`, as the volume and snapshot bodies do (they carried an
  offset or `Z`). Every Block Storage time is in UTC, whatever the host's zone.
- **A volume's `404`** reads "Volume <ref> could not be found." on every route, `<ref>` as the
  request named it; it read "volume could not be found." or "target volume could not be found." on
  some.
- **Administrators** reach any project's resource by id, as upstream: the volume actions and
  `PUT`, snapshot `PUT` and `os-reset_status`, a snapshot, backup or transfer created from another
  project's volume, backup show, restore and delete, group show, `PUT` and delete, transfer show and
  delete, snapshot manage, QoS spec show, update and delete, and the volume and snapshot metadata
  routes. These answered `404`, `500` or `202` with nothing changed. A snapshot, backup or new volume
  an administrator creates this way belongs to the administrator's own project. QoS specs belong to
  the deployment, as upstream's: the list holds every spec (it held the caller's project's).
- **Volume types named by a request**: a create or `os-retype` naming a type that does not exist,
  or a private type the caller was not granted, answers `404` "Volume type with name <name> could not
  be found." or "Volume type <id> could not be found."; `os-retype` created a public type of that
  name, and a create stored any name. A type named by id is stored and shown by its name.
- `os-vol-host-attr:host` is shown to administrators only. A type's extra specs are filtered for
  non-administrators to the user-visible set (`RESKEY:availability_zones`, `multiattach`,
  `replication_enabled`) in type bodies and `GET …/extra_specs`; `GET …/extra_specs/{key}` of another
  key answers `404`.
- The version documents (`GET /`, `GET /v3`) carry `updated` `2023-08-31T00:00:00Z`, upstream's
  (was `2021-04-07T00:00:00Z`).
- `os-extend` past the project's `per_volume_gigabytes` answers `413`.
- `DELETE …/volumes/{id}/metadata/{key}` answers `200` (was `204`). A key the volume does not hold
  answers `404` "Volume <id> has no metadata with key <key>." on `GET` and `DELETE`.
- An id that is not a UUID answers `404` on PostgreSQL on the volume, snapshot, backup, group,
  transfer and QoS spec routes by id; it answered `500`.
- `POST …/volumes/{id}/metadata` and `POST …/types/{id}/extra_specs` merge into the stored values; they
  replaced them. The metadata create answers the volume's whole metadata.
- A volume create's `metadata` is stored with the volume and shown in the answer; it was dropped.
- **Private volume types** are visible only to administrators and to projects granted access, in the
  type list and on every route naming a type by id; any other id answers `404` "Volume type <id> could
  not be found.". An administrator's `GET /v3/types` follows upstream's `is_public`: absent or true,
  public types and those granted to the administrator's project; false, private types; `none`, every
  type; any other value `400` "Invalid is_public filter [<value>]".
- Volume create accepts `size` as a string of digits and `image_id` as an alias of `imageRef`. A `size`
  or `os-extend` body that breaks upstream's schema answers upstream's jsonschema `400` before the
  lookup and the policy; "invalid size format", "volume size must be at least 1 GB", "invalid request
  body" and "os-extend must be an object" are gone. A create without a size answers "Invalid input
  received: Volume size 'None' must be an integer and greater than 0".
- `PUT /v3/types/{id}` no longer returns `os-volume-type-access:is_public`; `GET /v3/types/default`
  includes `extra_specs` for callers allowed to see them.
- Refusals name `volume:create_from_image` and `volume:extend_attached_volume` where upstream does.
- `DELETE /v3/types/{id}/extra_specs/{key}` answers `202` (was `204`), as upstream. An `os-extend` to a
  size not larger than the volume's answers `400` "Invalid input received: New size for extend must be
  greater than current size. (current: <size>, extended: <new_size>)."
- A database failure in a by-id lookup answers `500`, not `404`.
- A volume or snapshot create that failed and could not remove its own row no longer stays `creating`
  until a restart: the same process removes it, and its backing, within a minute. Nothing to do.
- `DELETE` of a volume or a snapshot answers `202` (was `204`), as upstream.
- Snapshot, backup, group and transfer `404`s name the id ("Snapshot <id> could not be found."); a QoS
  spec's reads "No such QoS spec <id>.". A path id in a urn or braced UUID form answers `404`;
  `os-attach`'s `instance_uuid` accepts any UUID form.
- `os-reset_status` on a volume or snapshot checks the status against upstream's list before the
  lookup (`400` "Volume status: <s> is invalid, valid statuses are: (…)."), stores it lowercased,
  refuses `deleting`, and refuses `in-use` for a volume without an attachment; it stored any string.
- Volume metadata — a create's `metadata`, `POST …/metadata` and `PUT …/metadata/{key}` — is checked
  against upstream's schema before the lookup: keys `^[a-zA-Z0-9-_:. /]{1,255}$`, string values up to
  255 characters (a long key answered `500`; empty or mis-patterned keys were stored). A key update
  whose body does not name the URI's key answers "Request body and URI mismatch".
- A size above `per_volume_gigabytes` (create, extend, transfer accept) answers "Requested volume size
  <n>G is larger than maximum allowed limit <m>G." (status `413` unchanged).
