# documents/crypto_utils.py
import os
import hashlib
from Crypto.Cipher import AES
from cryptography.fernet import Fernet
from django.conf import settings

# Récupérer la Master Key depuis settings
fernet = Fernet(settings.MASTER_KEY.encode())

def encrypt_file_content(file_content: bytes) -> dict:
    """
    Chiffre le contenu d'un fichier avec AES-256-GCM.
    Retourne: {
        'encrypted_data': bytes (IV + Ciphertext + Tag),
        'file_hash': str (SHA256 original),
        'wrapped_dek': str (Base64),
        'iv': str (Base64),
        'tag': str (Base64)
    }
    """
    # 1. Hash du fichier original (pour intégrité)
    file_hash = hashlib.sha256(file_content).hexdigest()
    
    # 2. Générer une DEK aléatoire (Data Encryption Key)
    dek = os.urandom(32)  # 256 bits
    wrapped_dek = fernet.encrypt(dek).decode()  # Chiffrée avec la Master Key
    
    # 3. Chiffrement AES-256-GCM
    iv = os.urandom(12)
    cipher = AES.new(dek, AES.MODE_GCM, nonce=iv)
    ciphertext, tag = cipher.encrypt_and_digest(file_content)  # ← tag généré ici
    
    # 4. Concaténer pour le stockage : IV + Ciphertext + Tag (très important)
    encrypted_blob = iv + ciphertext + tag
    
    return {
        'encrypted_blob': encrypted_blob,
        'file_hash': file_hash,
        'wrapped_dek': wrapped_dek,
        'iv': iv.hex(),
        'tag': tag.hex(),
    }

def decrypt_file_content(encrypted_blob: bytes, wrapped_dek: str, iv_hex: str, tag_hex: str) -> bytes:
    """
    Déchiffre le contenu d'un fichier.
    """
    # 1. Déchiffrer la DEK
    dek = fernet.decrypt(wrapped_dek.encode())
    
    # 2. Récupérer IV et Tag
    iv = bytes.fromhex(iv_hex)
    tag = bytes.fromhex(tag_hex)
    
    # 3. Extraire le ciphertext (l'encrypted_blob contient IV + Ciphertext + Tag,
    #    mais on a déjà IV et Tag dans la DB, donc on extrait juste le Ciphertext)
    #    ATTENTION : Dans votre stockage, vous ne stockez que le ciphertext pur
    #    car l'IV et le Tag sont dans la DB.
    #    Si vous stockez le blob complet, faites encrypted_blob[12:-16]
    
    # Hypothèse : vous stockez le fichier complet avec IV + Ciphertext + Tag
    # Mais comme on a IV et Tag en DB, on prend juste la partie au milieu
    ciphertext = encrypted_blob[12:-16]  # On retire IV (12) et Tag (16)
    
    # 4. Déchiffrer + Vérifier le tag (obligatoire pour la sécurité)
    cipher = AES.new(dek, AES.MODE_GCM, nonce=iv)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        return plaintext
    except ValueError:
        raise ValueError("Le fichier a été corrompu ou modifié (Tag invalide).")