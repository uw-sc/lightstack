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

Expected: green; every service's exhaustive route test (`TestPolicyRoutes`) runs for both entries;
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
as member token issue -f json | jq -r .roles
openstack token issue -f json | jq -r .roles
```

Expected: `admin manager member reader`; a member's token lists `member, reader`; the
administrator's all four.

## 4. Block Storage, `actual`

```bash
V=$(openstack volume create --size 1 v1 -f value -c id)
as reader volume list
as reader volume show $V
as reader volume create --size 1 r1
as reader volume set --name x $V
as reader volume delete $V
as member volume create --size 1 m1
as member volume set --name m2 m1
```

Expected: the reader lists and shows; create, set and delete fail with
`Policy doesn't allow volume:create to be performed. (HTTP 403)` and the like; the member succeeds.

## 5. Block Storage, `previous`

Restart with `LIGHTSTACK_API_VERSION=previous` and repeat §4.

Expected: the reader's create, set and delete succeed. `as member volume set --state error m2`
(`os-reset_status`) fails with `403` under both values.

## 6. Paths and checks (both values)

```bash
B=http://localhost:8776/v3
T=$(openstack token issue -f value -c id)
curl -s $B/ | jq -r '.versions[0] | .version, .updated'
curl -s -o /dev/null -w '%{http_code}\n' -X PATCH -H "X-Auth-Token: $T" -H 'Content-Type: application/json' -d '{"volume":{}}' $B/volumes/$V
curl -s -o /dev/null -w '%{http_code}\n' -H "X-Auth-Token: $T" $B/quota-sets/$P
curl -s -o /dev/null -w '%{http_code}\n' -H "X-Auth-Token: $T" $B/os-quota-sets/$P
S=$(openstack volume snapshot create --volume m2 s1 -f value -c id)
curl -s -X POST -H "X-Auth-Token: $T" -H 'Content-Type: application/json' -d '{"metadata":{"a/b":"x"}}' $B/snapshots/$S/metadata | jq -r .badRequest.message
K=$(openstack volume backup create --name b1 m2 -f value -c id)
curl -s -X POST -H "X-Auth-Token: $T" -H 'Content-Type: application/json' -d '{"restore":{}}' $B/backups/$K/action | jq -r .badRequest.message
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "X-Auth-Token: $T" -H 'Content-Type: application/json' -d '{"restore":{}}' $B/backups/$K/restore
```

Expected: `3.71`, `2023-08-31T00:00:00Z`; `404`, `404`, `200`; the regex message of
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

The manager's QoS policy succeeds. The member's availability-zone detail fails with
`Policy doesn't allow os_compute_api:os-availability-zone:detail to be performed.`

## 8. Contract suite and quick test, both values

```bash
for v in actual previous; do
  LIGHTSTACK_API_VERSION=$v ./bin/lightstack --config /tmp/ls.yaml &   # restart per value
  go test -p 1 ./test/contract/...
  ./test/quick_test.sh
done
```

Expected: green for both values.
