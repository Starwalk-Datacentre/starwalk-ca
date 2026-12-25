# Signature cases

What `crates/ca-pki/src/sshsig.rs` must say about 182 signature files. StarWalk Horizon reads the same files with code of its own, so each project can check its reading against the other's.

| Folder | From | What is read |
|---|---|---|
| `horizon/sshsig` | [StarWalk Horizon](https://github.com/Starwalk-Datacentre/starwalk-horizon), `tests/vectors`, byte for byte | `.sig` over `.msg` for the namespace in `.ns`, against the public keys in `.keys` |
| `horizon/sshsig-file` | the same | The text form alone: `.in` is a signature file |
| `horizon/sshsig-blob` | the same | The binary form alone: `.in` is what the base64 decodes to |
| `p256` | this project | As `horizon/sshsig`, for security keys on the P-256 curve, which that folder does not have |

`.verdict` is one line:

- `accept`, with `flags=<n> counter=<n>` for a security key. In `sshsig-file` and `sshsig-blob` it has the SHA-256 of the binary form.
- `refuse <code>`: `too_large`, `bad_signature` or `unknown_signer`.

The P-256 cases were made with `openssl` by a script that shares nothing with the Rust code. They imitate a security key: no real one was used. `ssh-keygen -Y verify` agrees with each of them, except the four whose names end in `with-a-zero-byte-too-many`. OpenSSH accepts those, and we refuse them, so that a signature has one written form.

The keys in these files are test keys. Nothing trusts them.
