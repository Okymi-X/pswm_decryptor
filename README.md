# pswm decryptor

Standalone decryptor for Julynx/pswm vault files.

`pswm` stores its vault as `cryptocode.encrypt()` output:

```text
base64(ciphertext)*base64(salt)*base64(nonce)*base64(gcm_tag)
```

The plaintext is tab-separated:

```text
alias<TAB>username<TAB>password
```

## Requirements

- Python 3
- PyCryptodome, importable as either `Cryptodome` or `Crypto`

On Debian/Kali-style systems this is usually already available through
`python3-pycryptodome`. With pip:

```bash
python3 -m pip install pycryptodomex
```

## Usage

Decrypt the local `crypted_pswm` file with an interactive password prompt:

```bash
./pswm_decryptor.py
```

Pass the master password directly:

```bash
./pswm_decryptor.py crypted_pswm -p 'master-password'
```

Try a newline-separated wordlist:

```bash
./pswm_decryptor.py crypted_pswm -w words.txt
```

Example result:

```text
[+] master password: <found-password>
Alias       Username  Password
----------  --------  --------------------
pswm        <user>    <master-password>
site        <user>    <stored-password>
```

Useful output modes:

```bash
./pswm_decryptor.py crypted_pswm -p 'master-password' --raw
./pswm_decryptor.py crypted_pswm -p 'master-password' --json
./pswm_decryptor.py crypted_pswm -p 'master-password' --alias example
```

## Notes

This tool is compatible with the crypto format used by
`https://github.com/Julynx/pswm`. It does not need the original `pswm` script or
the `cryptocode` package at runtime.

Do not commit target vaults, wordlists, or recovered credentials to a public
repository.
