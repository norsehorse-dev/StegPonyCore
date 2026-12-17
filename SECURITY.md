# Security

Report vulnerabilities privately to NorseHorse@norsehor.se. An age-encrypted report is welcome; the public key is on the StegPony site.

Things that count as security bugs here, beyond the usual memory and crypto bugs:

- Anything that lets someone without the secret tell a StegPony image from an untouched one more reliably than the steganalysis limits documented in FORMAT.md and the app's help.
- Anything that tells a slot holding a payload or decoy apart from a filler slot.
- Anything in the output that depends on the secret, the payload length beyond its bucket, or the platform that wrote it.
- A reveal that behaves differently (time, errors, output) for "wrong key" and "no payload" in a way an observer could use.

One documented exception: the OpenPGP key envelope (FORMAT.md section 3.4). Its positions and its body key come from the recipient key's primary fingerprint, which is public. Anyone who has that public key can tell with certainty that an image holds a message for it, can see its size class, and can take the still-encrypted OpenPGP message out. That is how the envelope is specified and is not a vulnerability. Against someone who does not have the public key, every point above holds for this envelope as for the others, and a way for such a person to find or single out the slot is a security bug.
