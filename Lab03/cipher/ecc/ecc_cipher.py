import ecdsa
import os


class ECCCipher:
    def __init__(self):
        self.keys_dir = os.path.join(os.path.dirname(__file__), "keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        self.private_key_path = os.path.join(self.keys_dir, "privateKey.pem")
        self.public_key_path = os.path.join(self.keys_dir, "publicKey.pem")

    def generate_keys(self):
        sk = ecdsa.SigningKey.generate()      # Tạo khóa riêng tư
        vk = sk.get_verifying_key()           # Lấy khóa công khai từ khóa riêng tư

        with open(self.private_key_path, "wb") as p:
            p.write(sk.to_pem())

        with open(self.public_key_path, "wb") as p:
            p.write(vk.to_pem())

    def load_keys(self):
        with open(self.private_key_path, "rb") as p:
            sk = ecdsa.SigningKey.from_pem(p.read())

        with open(self.public_key_path, "rb") as p:
            vk = ecdsa.VerifyingKey.from_pem(p.read())

        return sk, vk

    def sign(self, message, key):
        # Ký dữ liệu bằng khóa riêng tư
        return key.sign(message.encode("utf-8"))

    def verify(self, message, signature, key):
        _, vk = self.load_keys()
        try:
            return vk.verify(signature, message.encode("utf-8"))
        except ecdsa.BadSignatureError:
            return False
