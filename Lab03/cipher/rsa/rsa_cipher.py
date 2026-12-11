
import rsa
import os


class RSACipher:

    def __init__(self):
        # Duong dan thu muc keys
        self.keys_dir = os.path.join(
            os.path.dirname(__file__),
            "keys"
        )

        os.makedirs(self.keys_dir, exist_ok=True)

        self.private_key_path = os.path.join(
            self.keys_dir,
            "privateKey.pem"
        )

        self.public_key_path = os.path.join(
            self.keys_dir,
            "publicKey.pem"
        )

    # Tao cap khoa RSA
    def generate_keys(self):
        public_key, private_key = rsa.newkeys(2048)

        with open(self.private_key_path, "wb") as f:
            f.write(private_key.save_pkcs1())

        with open(self.public_key_path, "wb") as f:
            f.write(public_key.save_pkcs1())

    # Doc khoa tu file
    def load_keys(self):
        with open(self.private_key_path, "rb") as f:
            private_key = rsa.PrivateKey.load_pkcs1(f.read())

        with open(self.public_key_path, "rb") as f:
            public_key = rsa.PublicKey.load_pkcs1(f.read())

        return private_key, public_key

    # Ma hoa
    def encrypt(self, message, key):
        return rsa.encrypt(message.encode("utf-8"), key)

    # Giai ma
    def decrypt(self, ciphertext, key):
        return rsa.decrypt(ciphertext, key).decode("utf-8")

    # Tao chu ky so
    def sign(self, message, key):
        return rsa.sign(
            message.encode("utf-8"),
            key,
            "SHA-256"
        )

    # Xac thuc chu ky
    def verify(self, message, signature, key):
        try:
            rsa.verify(
                message.encode("utf-8"),
                signature,
                key
            )
            return True

        except rsa.VerificationError:
            return False
