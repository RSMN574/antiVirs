# The apt repository

`https://rsmn574.github.io/antiVirs/apt` is built by [`apt.yml`](../../.github/workflows/apt.yml) each time a release is published. It holds the `.deb` files of the three newest releases, is signed, and is then tested by installing from it in clean Debian and Ubuntu containers. To rebuild it, run the workflow by hand.

| File | |
|---|---|
| `build-repo.sh` | Builds and signs the repository from a folder of `.deb` files |
| `antivirs.asc` | The public key. Every computer that uses the repository trusts it |
| `new-signing-key.ps1` | Makes the signing key, once, on the owner's computer |
| `test-key.sh` | A throwaway key for the tests |

## The signing key

`new-signing-key.ps1` stores the secret key in two places: as `APT_SIGNING_KEY` in the GitHub environment `github-pages`, and in a backup file encrypted with a passphrase. GitHub does not show a secret again, so the backup is the only copy that can be read. To put it back:

```bash
gpg --decrypt antiVirs-apt-key-XXXXXXXX.gpg | gh secret set APT_SIGNING_KEY --env github-pages
```

If the key is lost or stolen, make a new one with `-Replace`, commit the new `antivirs.asc`, run the workflow, and tell the users to download `antivirs.sources` again. Until they do, `apt update` refuses the repository.
