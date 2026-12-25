# Quickstart: verify Block Storage per release and persona enforcement

Stub mode covers everything. Run from the root of the `feature/677` worktree.

## 1. Unit tests, both backends

```bash
make db-up
LIGHTSTACK_TEST_DB_URL='postgres://lightstack:secret@localhost:5432/lightstack?sslmode=disable' go test -p 1 ./internal/...
LIGHTSTACK_TEST_DB_URL='sqlite:///tmp/ls-test/t.db' go test -p 1 ./internal/...
go test -p 1 ./internal/... -run 'Policy|Persona|ImpliedRoles' -v
go test -p 1 ./internal/cinder/... ./internal/glance/... ./internal/reservation/... -run 'Sweep|Holds' -v
```

Expected: green; every service's exhaustive route tests (`Test<Service>RoutePersonas`,
`Test<Service>RouteRecord`) run for both entries;
the sweep tests remove an own `creating` leftover no request holds and leave a held one (FR-015a).

## 2. Start Lightstack, once per value

```bash
make build
cp config/lightstack.yaml /tmp/ls.yaml
LIGHTSTACK_API_VERSION=actual ./bin/lightstack --config /tmp/ls.yaml &   # later: previous
source ~/.lightstack-env
P=$(openstack project show default -f value -c id)
for r in reader member manager; do
  openstack user create --password secret q-$r
  openstack role add --project default --user q-$r $r
done
as() { OS_USERNAME=q-$1 OS_PASSWORD=secret openstack "${@:2}"; }
```

## 3. Token roles carry the chain

```bash
openstack role list -f value -c Name | sort
roles() { T=$(as "$1" token issue -f value -c id); curl -s -H "X-Auth-Token: $T" -H "X-Subject-Token: $T" "$OS_AUTH_URL/auth/tokens" | jq -c '[.token.roles[].name]'; }
roles member
T=$(openstack token issue -f value -c id); curl -s -H "X-Auth-Token: $T" -H "X-Subject-Token: $T" "$OS_AUTH_URL/auth/tokens" | jq -c '[.token.roles[].name]'
```

`openstack token issue` shows no roles; the Identity API's token body does.

Expected: `admin manager member reader`; a member's token lists `member, reader`; the
administrator's all four.

## 4. Block Storage, `actual`

Every name carries the value and every later step names a volume by id, so §5 can repeat this
section against the same database without an ambiguous name.

```bash
v=actual
V=$(openstack volume create --size 1 v1-$v -f value -c id)
as reader volume list
as reader volume show $V
as reader volume create --size 1 r1-$v
as reader volume set --name x-$v $V
as reader volume delete $V
M=$(as member volume create --size 1 m1-$v -f value -c id)
as member volume set --name m2-$v $M
as member volume set --state error $M
```

Expected: the reader lists and shows; create, set and delete fail with
`Policy doesn't allow volume:create to be performed. (HTTP 403)` and the like; the member's create and
rename succeed; the member's `--state error` (`os-reset_status`) fails with `403`.

## 5. Block Storage, `previous`

Restart with `LIGHTSTACK_API_VERSION=previous`, then repeat §4 with `v=previous`.

Expected: the reader's create, set and delete succeed. The member's `--state error` still fails with
`403`: `os-reset_status` is the administrator's under both values.

## 6. Paths and checks (both values)

```bash
B=http://localhost:8776/v3
T=$(openstack token issue -f value -c id)
curl -s http://localhost:8776/ | jq -r '.versions[0] | .version, .updated'
W=$(openstack volume create --size 1 p-$v -f value -c id)
curl -s -o /dev/null -w '%{http_code}\n' -X PATCH -H "X-Auth-Token: $T" -H 'Content-Type: application/json' -d '{"volume":{}}' $B/volumes/$W
curl -s -o /dev/null -w '%{http_code}\n' -H "X-Auth-Token: $T" $B/quota-sets/$P
curl -s -o /dev/null -w '%{http_code}\n' -H "X-Auth-Token: $T" $B/os-quota-sets/$P
S=$(openstack volume snapshot create --volume $M s1-$v -f value -c id)
curl -s -X POST -H "X-Auth-Token: $T" -H 'Content-Type: application/json' -d '{"metadata":{"a/b":"x"}}' $B/snapshots/$S/metadata | jq -r .badRequest.message
K=$(openstack volume backup create --name b1-$v $M -f value -c id)
curl -s -X POST -H "X-Auth-Token: $T" -H 'Content-Type: application/json' -d '{"restore":{}}' $B/backups/$K/action | jq -r .badRequest.message
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "X-Auth-Token: $T" -H 'Content-Type: application/json' -d '{"restore":{}}' $B/backups/$K/restore
```

Expected: `3.71`, `2023-08-31T00:00:00Z`; `404` for the existing volume `$W` (the `PATCH` route is
gone, not the volume), `404`, `200`; the regex message of
`contracts/block-storage-api.md`; "There is no such action: restore. …"; `202`.

## 7. Other services (both values)

```bash
as reader server list
as reader network list
as reader image list
as reader network create rn
as reader image create --disk-format raw --container-format bare ri
as reader ec2 credentials create
as member network qos policy create mq
as manager network qos policy create mq
as member availability zone list --long --compute
```

Expected: the three lists succeed. The four writes fail:
- the network create with `rule:create_network is disallowed by policy`;
- the image create with `You are not authorized to complete add_image action.`;
- the EC2 credential with `You are not authorized to perform the requested action: identity:ec2_create_credential.`;
- the member's QoS policy with `rule:create_policy is disallowed by policy`.

The manager's QoS policy succeeds. The member's availability-zone detail is refused (`403`
`Policy doesn't allow os_compute_api:os-availability-zone:detail to be performed.` in the server
log); the client then falls back to the plain list and shows it without hosts.

## 8. Contract suite and quick test, both values

The server, the contract suite and `test/quick_test.sh` each read `LIGHTSTACK_API_VERSION` from their own
environment and fall back to `actual` without it, so the loop exports it for all three. The unit tests of §1 need no
loop: they run both entries in one pass. Stop the server §2 or §5 started first (`fg`, then Ctrl-C); the loop
tracks its own by the pid in `/tmp/ls.pid` and stops it before starting the next value.

```bash
export LIGHTSTACK_DB_URL='postgres://lightstack:secret@localhost:5432/lightstack?sslmode=disable'
export LIGHTSTACK_METADATA_TRUST_INSTANCE_HEADER=true
for v in actual previous; do
  export LIGHTSTACK_API_VERSION=$v
  if [ -f /tmp/ls.pid ]; then
    kill "$(cat /tmp/ls.pid)"
    while kill -0 "$(cat /tmp/ls.pid)" 2>/dev/null; do sleep 1; done
    rm /tmp/ls.pid
  fi
  sh -c 'echo $$ > /tmp/ls.pid; exec ./bin/lightstack --config /tmp/ls.yaml' > /tmp/ls-$v.log 2>&1 &
  timeout 60 sh -c 'for p in 35357 8774 8775 9696 8776 9292; do until curl -s -o /dev/null http://localhost:$p/ ; do sleep 1; done; done' || break
  grep -F "API version: $v (OpenStack " /tmp/ls-$v.log || break
  go test -count=1 -p 1 ./test/contract/... || break
  ./test/quick_test.sh || break
done
kill "$(cat /tmp/ls.pid)"
rm /tmp/ls.pid
```

Expected: for each value the startup line names it (`API version: actual (OpenStack 2026.2 Hibiscus)`, then
`API version: previous (OpenStack 2026.1 Gazpacho)`), and both suites are green. The loop stops at the first
failure; that value's server log stays in `/tmp/ls-<value>.log`.
