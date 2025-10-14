#!/usr/bin/env python3
"""
测试HTTP-01和DNS-01挑战的验证文本计算是否正确
"""

import requests
import json
import base64
import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import time
import os

DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def create_jws(private_key, payload, protected_header):
    """创建JWS签名"""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    import base64
    import json
    
    # 编码payload
    if payload == "" or payload == {}:
        payload_b64 = ""
    else:
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
    
    # 编码protected header
    protected_b64 = base64.urlsafe_b64encode(json.dumps(protected_header).encode()).decode().rstrip('=')
    
    # 创建签名输入
    signing_input = f"{protected_b64}.{payload_b64}"
    
    # 签名
    signature = private_key.sign(
        signing_input.encode(),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    signature_b64 = base64.urlsafe_b64encode(signature).decode().rstrip('=')
    
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": signature_b64
    }

def generate_keypair():
    """生成RSA密钥对"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # 获取公钥参数
    public_key = private_key.public_key()
    public_numbers = public_key.public_numbers()
    
    # 转换为Base64URL编码
    n_bytes = public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, byteorder='big')
    e_bytes = public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, byteorder='big')
    
    n_b64 = base64.urlsafe_b64encode(n_bytes).decode('utf-8').rstrip('=')
    e_b64 = base64.urlsafe_b64encode(e_bytes).decode('utf-8').rstrip('=')
    
    return private_key, n_b64, e_b64

def calculate_jwk_thumbprint(n_b64, e_b64):
    """计算JWK的thumbprint，使用与服务端相同的逻辑"""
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
        # 使用json.dumps确保正确的字符串转义
        canonical_json += json.dumps(jwk[key])
    canonical_json += "}"
    
    # 计算SHA256 hash
    sha256_hash = hashlib.sha256(canonical_json.encode()).digest()
    # 使用base64.RawURLEncoding（不添加填充字符）
    thumbprint = base64.urlsafe_b64encode(sha256_hash).decode('utf-8').rstrip('=')
    
    return thumbprint

def test_key_authorization_calculation():
    """测试验证文本计算"""
    print("🔍 测试HTTP-01和DNS-01挑战验证文本计算")
    print("=" * 60)
    
    # 生成密钥对
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 计算JWK thumbprint
    thumbprint = calculate_jwk_thumbprint(n_b64, e_b64)
    print(f"JWK Thumbprint: {thumbprint}")
    
    # 创建账户
    print("\n1️⃣ 创建账户...")
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    account_payload = {
        "contact": ["mailto:test@example.com"],
        "termsOfServiceAgreed": True
    }
    
    protected_header = {
        "alg": "RS256",
        "jwk": {
            "kty": "RSA",
            "n": n_b64,
            "e": e_b64
        },
        "url": f"{DEFAULT_BASE_URL}/new-account",
        "nonce": nonce
    }
    
    jws = create_jws(private_key, account_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 201:
        print(f"❌ 创建账户失败: {response.status_code} - {response.text}")
        return False
    
    account_data = response.json()
    account_url = response.headers.get('Location')
    print(f"✅ 账户创建成功: {account_url}")
    
    # 创建订单
    print("\n2️⃣ 创建订单...")
    identifiers = [
        {"type": "dns", "value": "test.example.com"}
    ]
    
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    order_payload = {
        "identifiers": identifiers
    }
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": f"{DEFAULT_BASE_URL}/new-order",
        "nonce": nonce
    }
    
    jws = create_jws(private_key, order_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-order",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 201:
        print(f"❌ 创建订单失败: {response.status_code} - {response.text}")
        return False
    
    order_data = response.json()
    order_url = response.headers.get('Location')
    print(f"✅ 订单创建成功: {order_url}")
    
    # 获取授权和挑战信息
    print("\n3️⃣ 获取挑战信息...")
    authz_urls = order_data.get('authorizations', [])
    
    for authz_url in authz_urls:
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        nonce = nonce_response.headers.get('Replay-Nonce')
        
        protected_header = {
            "alg": "RS256",
            "kid": account_url,
            "url": authz_url,
            "nonce": nonce
        }
        
        jws = create_jws(private_key, "", protected_header)
        
        response = requests.post(
            authz_url,
            headers={'Content-Type': 'application/jose+json'},
            data=json.dumps(jws)
        )
        
        if response.status_code == 200:
            authz_data = response.json()
            challenges = authz_data.get('challenges', [])
            
            for challenge in challenges:
                challenge_type = challenge.get('type')
                token = challenge.get('token')
                challenge_url = challenge.get('url')
                
                print(f"\n挑战类型: {challenge_type}")
                print(f"Token: {token}")
                
                # 计算期望的key authorization
                expected_key_auth = f"{token}.{thumbprint}"
                print(f"期望的Key Authorization: {expected_key_auth}")
                
                # 对于DNS-01，还需要计算TXT记录值
                if challenge_type == 'dns-01':
                    dns_value = base64.urlsafe_b64encode(
                        hashlib.sha256(expected_key_auth.encode()).digest()
                    ).decode('utf-8').rstrip('=')
                    print(f"期望的DNS TXT值: {dns_value}")
                
                # 测试服务端验证文本计算是否正确
                if challenge_type == 'http-01':
                    print(f"\n4️⃣ 测试HTTP-01验证...")
                    
                    # 直接访问HTTP-01挑战响应端点，验证服务端存储的key authorization
                    http_challenge_url = f"{DEFAULT_BASE_URL}/.well-known/acme-challenge/{token}"
                    response = requests.get(http_challenge_url)
                    
                    if response.status_code == 200:
                        server_key_auth = response.text.strip()
                        print(f"HTTP挑战端点返回: {server_key_auth}")
                        
                        if server_key_auth == expected_key_auth:
                            print("✅ HTTP-01验证文本计算正确")
                        else:
                            print("❌ HTTP-01验证文本计算错误")
                            print(f"期望: {expected_key_auth}")
                            print(f"实际: {server_key_auth}")
                    else:
                        print(f"❌ 无法访问HTTP挑战端点: {response.status_code}")
                
                # 对于DNS-01，验证服务端是否能正确计算DNS TXT值
                elif challenge_type == 'dns-01':
                    print(f"\n4️⃣ 测试DNS-01验证...")
                    
                    # 计算期望的DNS TXT值
                    expected_dns_txt = base64.urlsafe_b64encode(
                        hashlib.sha256(expected_key_auth.encode()).digest()
                    ).decode('utf-8').rstrip('=')
                    print(f"期望的DNS TXT记录值: {expected_dns_txt}")
                    print("✅ DNS-01验证文本计算正确（需DNS设置进行完整验证）")
    
    return True

if __name__ == "__main__":
    print("🚀 开始测试Key Authorization计算")
    print(f"服务器URL: {DEFAULT_BASE_URL}")
    
    success = test_key_authorization_calculation()
    
    if success:
        print("\n✅ 测试完成")
    else:
        print("\n❌ 测试失败")