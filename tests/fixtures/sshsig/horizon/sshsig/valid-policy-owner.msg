format = starwalk-policy
version = 1
policy_version = 7
applies_to = app-1
max_validity = 3600
registries = registry.example.com
memory_mb_per_app = 512
cpu_millis_per_app = 2000
apps_max = 20
power_config = no
power_self_update = no
power_software_keys = no

[environment production]
signers = 2

[environment staging]
signers = 1

[app shop]
environment = production

[signer admin-dev]
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFqvdmVvnQ2ufAmbwrCPz75xr5EExQQLslHrgPNnSZ9DAAAABHNzaDo=
apps = shop
actions = deploy,remove

[signer admin-lead]
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJ6B12kiBwAVITkJ3mfNuvQsZUrt//qKtehhz8AmABQkAAAABHNzaDo=
apps = *
actions = deploy,remove

[signer admin-ops]
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=
apps = *
actions = deploy,remove
