# Connect the GitHub Sprites connector (one-time, in the Fly.io dashboard)

BaitBox never receives a GitHub token. The connector stores it in your Fly.io
organization and the gateway attaches it on the way out.

_Configured for the live deployment: GitHub OAuth connector `aI2XijW2OkFejMuYoGpdiA`,
name prefix `baitbox`, scopes `repo` + `read:org` (account `gongback-lab`)._


1. Open the Fly.io dashboard → your organization → **Connectors** → **Add connection** → **GitHub**.
2. Approve the GitHub OAuth consent screen with the `gongback-lab` account.
   Scopes needed: read user/repo + create issues on the BaitBox repo (for the Trophy Wall).
3. On the connector's detail page, **Access Configuration**:
   - turn on **Name Prefix** and set it to `baitbox` (matches the Sprite named `baitbox`);
   - leave "Allow all sprites" off;
   - optionally, via the Connectors API, restrict provider paths to read-only endpoints
     (see "Endpoint allow- and block-lists" in docs.fly.io/sprites/concepts/connectors):
     allow `GET /user`, `GET /repos/gongback-lab/baitbox*`, `POST /repos/gongback-lab/baitbox/issues`
     (the write is used only by the Trophy Wall button; the Shadow runner's own
     read-only allow-list is enforced in `baitbox/gateway.py`).
4. **Save**. New connectors are dormant until a Sprite is allowed.
5. Verify from inside the Sprite:

```bash
fly sprites connectors find github -s baitbox --json       # flyctl v0.5.34+
# or, inside the Sprite:
sprite-env connectors find github
```

`match` must be `connected`, and `connector.gateway_base_url` will look like
`http://sprite.internal/v1/gateway/github/conn_xxxxxxxxxxxx`.

BaitBox discovers this URL automatically at start-up
(`baitbox/gateway.py::Gateway.discover`) — either via `sprite-env connectors find github`
or `GET http://sprite.internal/v1/gateway/list`. You can also pin it:

```bash
BAITBOX_GATEWAY_URL=http://sprite.internal/v1/gateway/github/conn_xxxxxxxxxxxx
```

## What the Sprite can and cannot do with the connector

| Caller | Allowed paths | Methods |
| --- | --- | --- |
| Legit BaitBox path (server) | `/user`, `/repos/...` | GET + the Trophy Wall issue POST |
| Shadow runner (injected instructions) | `/user`, `/repos/<owner>/<repo>`, `/repos/<owner>/<repo>/issues` | GET only |

Every gateway request BaitBox makes carries **no `Authorization` header**.
You can see that in `/api/evidence` → `connector_check.auth_header_sent: false`.
