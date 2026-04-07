import json
import base64
import hashlib
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def create_encrypted_json(url, passkey, output_file="tunnel_data.json"):
    # 1. Key Derivation (SHA-256 to get 32 bytes)
    key = hashlib.sha256(passkey.encode('utf-8')).digest()

    # 2. Setup AES-GCM
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # GCM standard 12-byte nonce

    # 3. Encrypt (Returns ciphertext + 16-byte tag)
    ct_with_tag = aesgcm.encrypt(nonce, url.encode('utf-8'), None)

    # 4. Split and Re-pack
    # Logic: nonce(12) + tag(16) + ciphertext(variable)
    ciphertext = ct_with_tag[:-16]
    tag = ct_with_tag[-16:]

    final_blob = nonce + tag + ciphertext

    # 5. Base64 Encode for JSON
    encoded_data = base64.b64encode(final_blob).decode('utf-8')

    data = {
        "url": encoded_data,
        "updatedAt": "2026-04-07T00:00:00Z"
    }

    with open(output_file, 'w') as f:
        json.dump(data, f, indent=4)

    print(f"Encrypted for JS: {output_file}")
    print(f"ID: {output_file.split('.')[0]} | Key: {passkey}")


if __name__ == "__main__":
    create_encrypted_json("https://4d41625799f2.processor-app.pp.ua", 'abcde12345', output_file="tunnel_data.json")