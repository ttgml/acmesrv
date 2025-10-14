#!/usr/bin/env python3
"""
第三方私钥Key Authorization验证工具
输入：第三方私钥文件路径
输出：该私钥对应的JWK thumbprint和验证文本计算结果
"""

import requests
import json
import base64
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa
import sys
import os

DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def load_private_key_from_pem(pem_file_path):
    """从PEM文件加载私钥"""
    try:
        with open(pem_file_path, 'rb') as f:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=None,
            )
        return private_key, None
    except Exception as e:
        return None, str(e)

def extract_public_key_params(private_key):
    """从私钥提取公钥参数"""
    public_key = private_key.public_key()
    public_numbers = public_key.public_numbers()
    
    # 转换为Base64URL编码
    n_bytes = public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, byteorder='big')
    e_bytes = public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, byteorder='big')
    
    n_b64 = base64.urlsafe_b64encode(n_bytes).decode('utf-8').rstrip('=')
    e_b64 = base64.urlsafe_b64encode(e_bytes).decode('utf-8').rstrip('=')
    
    return n_b64, e_b64

def calculate_jwk_thumbprint(n_b64, e_b64):
    """计算JWK thumbprint"""
    # 创建规范的JWK，按照RFC 7638标准
    jwk = {
        "e": e_b64,
        "kty": "RSA",
        "n": n_b64
    }
    
    # 排序键并创建规范JSON，使用标准JSON序列化
    sorted_keys = sorted(jwk.keys())
    canonical_json = "{"
    for i, key in enumerate(sorted_keys):
        if i > 0:
            canonical_json += ","
        canonical_json += f'"{key}":'
        canonical_json += json.dumps(jwk[key])
    canonical_json += "}"
    
    # 计算SHA256 hash
    sha256_hash = hashlib.sha256(canonical_json.encode()).digest()
    
    # 使用base64.RawURLEncoding（不添加填充字符）
    thumbprint = base64.urlsafe_b64encode(sha256_hash).decode('utf-8').rstrip('=')
    
    return thumbprint

def get_account_info_from_thumbprint(thumbprint):
    """通过thumbprint获取账户信息"""
    account_url = f"{DEFAULT_BASE_URL}/account/{thumbprint}"
    try:
        response = requests.get(account_url)
        if response.status_code == 200:
            return response.json()
        return None
    except:
        return None

def verify_third_party_key(pem_file_path):
    """验证第三方私钥"""
    print(f"🔍 验证第三方私钥: {pem_file_path}")
    print("=" * 60)
    
    # 加载私钥
    private_key, error = load_private_key_from_pem(pem_file_path)
    if not private_key:
        print(f"❌ 加载私钥失败: {error}")
        return False
    
    print("✅ 私钥加载成功")
    
    # 提取公钥参数
    n_b64, e_b64 = extract_public_key_params(private_key)
    
    print(f"\n=== 公钥信息 ===")
    print(f"模数n (Base64URL): {n_b64[:50]}...")
    print(f"指数e (Base64URL): {e_b64}")
    
    # 计算JWK thumbprint
    thumbprint = calculate_jwk_thumbprint(n_b64, e_b64)
    
    print(f"\n=== JWK Thumbprint ===")
    print(f"Thumbprint: {thumbprint}")
    
    # 检查账户是否存在
    account_info = get_account_info_from_thumbprint(thumbprint)
    
    if account_info:
        print(f"\n=== 账户信息 ===")
        print(f"✅ 账户已存在")
        print(f"账户ID: {account_info.get('id')}")
        print(f"状态: {account_info.get('status')}")
        print(f"创建时间: {account_info.get('created_at')}")
        if account_info.get('contact'):
            print(f"联系方式: {account_info.get('contact')}")
    else:
        print(f"\n=== 账户信息 ===")
        print("ℹ️  账户不存在，需要创建新账户")
    
    # 示例计算
    print(f"\n=== 验证文本计算示例 ===")
    example_token = "example_token_12345"
    key_auth = f"{example_token}.{thumbprint}"
    print(f"示例Token: {example_token}")
    print(f"Key Authorization: {key_auth}")
    
    # DNS-01计算
    dns_hash = hashlib.sha256(key_auth.encode()).digest()
    dns_txt = base64.urlsafe_b64encode(dns_hash).decode('utf-8').rstrip('=')
    print(f"DNS TXT值: {dns_txt}")
    
    print(f"\n=== 验证结果 ===")
    print("✅ 第三方私钥验证完成")
    print("该私钥可以用于ACME协议验证")
    print(f"对应的Account ID: {thumbprint}")
    
    return True

def main():
    if len(sys.argv) != 2:
        print("用法: python3 verify_third_party_key.py <私钥文件路径>")
        print("示例: python3 verify_third_party_key.py third_user_key.pem")
        return
    
    pem_file_path = sys.argv[1]
    verify_third_party_key(pem_file_path)

if __name__ == "__main__":
    main()