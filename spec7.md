# Private images, encrypted disks, snapshots

Status: built, 2026-12-21. The design is in [`registry.md`](https://github.com/kermanich/design/blob/main/base-resources/registry.md), [`secret.md`](https://github.com/kermanich/design/blob/main/base-resources/secret.md) and [`volume.md`](https://github.com/kermanich/design/blob/main/base-resources/volume.md). Parts of it are in the core and the sdk.

## 1. Logins for private registries

```yaml
kind: Secret
name: ghcr
spec:
  registry: ghcr.io/acme                          # sent nowhere else
  source: {import: {keys: [username, password]}}  # a person gives them with `kermanich secret set`
  access: [{to: Service/shop, role: pull}]
---
kind: Service
name: shop
spec:
  pod:
    logins: [Secret/ghcr]
    containers: {main: {image: "ghcr.io/acme/shop@sha256:…"}}
```

- **The secret names its registry**, not the workload. A changed image cannot make a node send the password to another place. `registry` cannot be changed later, because the old password would go to the new place. A path in it, such as `ghcr.io/acme`, ends at a slash: it does not fit `ghcr.io/acme2`. Of several logins the longest that fits is taken.
- **The plan refuses** a login that fits no image of the workload, two for the same place, one without `registry`, and one whose `access` does not list the workload.
- **`role: pull`** lets the node log in and nothing else. Who has only this role cannot mount the password or put it into a variable. `read` includes `pull`.
- **The value** goes like every other secret: from the person to the courier, and in the envelope of the copy to its node. The agent asks for it only when it has to pull, uses it in memory, and does not write it down for that. When the copy has other secrets too, the envelope on its disk holds all of them, sealed for the key of the node. No value is in Git, a plan, a log, the audit or the store.
- **A new password starts nothing again.** An assignment names the secret and no version. The next pull takes the newest one, and a copy that waits for its image tries it within a minute.
- **A private image stays private on the node.** The agent notes which secret opened the registry for an image. A copy without that secret gets the image only if the registry says yes to its own login, or to none. One that has the secret starts again without registry, courier or core.
- **`loginAt: gitlab.com`** names a second host that may get the login, for registries whose tokens come from elsewhere. Without it a registry that sends the agent to another host for a token is refused; Docker Hub works as it is.
- A registry without TLS gets a login only if the administrator of the machine listed it in `plainHttpRegistries`.
- A node that does not know logins refuses the copy with `NotSupported`. Until `kermanich upgrade finish`, the plan refuses `logins`: cores of the release before do not know the word.

**What you see:** `ImageRefused` when the registry says no to who we are, `ImageNotFound` when it knows no such image (many registries say this instead of no), `SecretsUnavailable` when the courier cannot be asked.

**Not built:** tokens that end after some hours (ECR, Google, Azure), because they need the credential broker; one login for a whole namespace; the login for the image of the agent's own proxy.

| Source | Take | Do differently |
|---|---|---|
| Kubernetes `2ab9ae2a`: `pkg/credentialprovider/keyring.go`, lines 119–230 | the most specific path wins; short names mean Docker Hub | no wildcards in host names; a path ends at a slash; the place is part of the secret, and one that fits nothing is a mistake in the plan instead of silence |
| same: `pkg/kubelet/images/pullmanager/image_pull_manager.go`, lines 184–320, and KEP-2535 `c8f520d6` | remember which secret opened an image, by its ID, and ask the registry for everybody else | the note is part of the file that says the image is complete, so there is no time in between without one |
| `oci-client` 0.20.0: `src/client/{auth,config,request}.rs` | sends a login only to the registry, Docker's token service, or hosts that we name (CVE-2020-15157) | it remembers tokens by registry and not by login, so each login gets a client of its own |
