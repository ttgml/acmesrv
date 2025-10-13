#!/usr/bin/env python3
"""
测试通配符域名的挑战类型选择逻辑
"""

import json
import base64
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
import os

# 默认服务器URL
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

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

def create_jws(private_key, payload, protected_header):
    """创建JWS签名"""
    # 编码头部
    protected_b64 = base64.urlsafe_b64encode(
        json.dumps(protected_header).encode('utf-8')
    ).decode('utf-8').rstrip('=')
    
    # 编码载荷
    payload_b64 = base64.urlsafe_b64encode(
        json.dumps(payload).encode('utf-8')
    ).decode('utf-8').rstrip('=')
    
    # 创建签名输入
    signature_input = f"{protected_b64}.{payload_b64}"
    
    # 创建签名
    signature = private_key.sign(
        signature_input.encode('utf-8'),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    signature_b64 = base64.urlsafe_b64encode(signature).decode('utf-8').rstrip('=')
    
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": signature_b64
    }

def test_wildcard_challenge_types():
    """测试通配符域名的挑战类型"""
    print("🧪 测试通配符域名的挑战类型选择")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 1. 创建账户
    print("1️⃣ 创建账户...")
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
    
    # 2. 测试通配符域名订单
    print("\n2️⃣ 测试通配符域名订单...")
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # 通配符域名订单
    wildcard_order_payload = {
        "identifiers": [
            {
                "type": "dns",
                "value": "*.simple.com"
            }
        ]
    }
    
    protected_header["url"] = f"{DEFAULT_BASE_URL}/new-order"
    protected_header["nonce"] = nonce
    protected_header["kid"] = account_url
    # 移除jwk，使用kid
    del protected_header["jwk"]
    
    jws = create_jws(private_key, wildcard_order_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-order",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 201:
        print(f"❌ 创建通配符订单失败: {response.status_code} - {response.text}")
        return False
    
    order_data = response.json()
    order_url = response.headers.get('Location')
    print(f"✅ 通配符订单创建成功: {order_url}")
    print(f"订单数据: {json.dumps(order_data, indent=2)}")
    
    # 3. 检查授权和挑战
    print("\n3️⃣ 检查通配符域名的授权和挑战...")
    authz_urls = order_data.get('authorizations', [])
    
    for i, authz_url in enumerate(authz_urls):
        print(f"\n检查授权 {i+1}: {authz_url}")
        
        # 获取授权详情
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        nonce = nonce_response.headers.get('Replay-Nonce')
        
        protected_header["url"] = authz_url
        protected_header["nonce"] = nonce
        
        # GET请求不需要payload
        empty_payload = ""
        
        jws = create_jws(private_key, empty_payload, protected_header)
        
        response = requests.get(
            authz_url,
            headers={'Content-Type': 'application/jose+json'},
            data=json.dumps(jws)
        )
        
        if response.status_code != 200:
            print(f"❌ 获取授权失败: {response.status_code} - {response.text}")
            continue
        
        authz_data = response.json()
        print(f"授权数据: {json.dumps(authz_data, indent=2)}")
        
        # 检查挑战类型
        challenges = authz_data.get('challenges', [])
        for challenge in challenges:
            challenge_type = challenge.get('type')
            print(f"挑战类型: {challenge_type}")
            
            if authz_data.get('wildcard', False):
                if challenge_type == 'dns-01':
                    print("✅ 通配符域名使用dns-01挑战 - 正确")
                elif challenge_type == 'http-01':
                    print("❌ 通配符域名使用http-01挑战 - 错误！应该使用dns-01")
            else:
                print(f"普通域名，挑战类型: {challenge_type}")
    
    # 4. 测试混合域名订单
    print("\n4️⃣ 测试混合域名订单（通配符+普通）...")
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    mixed_order_payload = {
        "identifiers": [
            {
                "type": "dns",
                "value": "*.simple.com"
            },
            {
                "type": "dns",
                "value": "simple.com"
            }
        ]
    }
    
    protected_header["url"] = f"{DEFAULT_BASE_URL}/new-order"
    protected_header["nonce"] = nonce
    
    jws = create_jws(private_key, mixed_order_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-order",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 201:
        print(f"❌ 创建混合订单失败: {response.status_code} - {response.text}")
        return False
    
    mixed_order_data = response.json()
    mixed_order_url = response.headers.get('Location')
    print(f"✅ 混合订单创建成功: {mixed_order_url}")
    
    # 检查混合订单的授权
    print("\n检查混合订单的授权...")
    mixed_authz_urls = mixed_order_data.get('authorizations', [])
    
    for i, authz_url in enumerate(mixed_authz_urls):
        print(f"\n检查混合订单授权 {i+1}: {authz_url}")
        
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        nonce = nonce_response.headers.get('Replay-Nonce')
        
        protected_header["url"] = authz_url
        protected_header["nonce"] = nonce
        
        jws = create_jws(private_key, "", protected_header)
        
        response = requests.get(
            authz_url,
            headers={'Content-Type': 'application/jose+json'},
            data=json.dumps(jws)
        )
        
        if response.status_code == 200:
            authz_data = response.json()
            challenges = authz_data.get('challenges', [])
            is_wildcard = authz_data.get('wildcard', False)
            
            print(f"标识符: {authz_data.get('identifier', {}).get('value', '未知')}")
            print(f"通配符: {is_wildcard}")
            
            for challenge in challenges:
                challenge_type = challenge.get('type')
                print(f"  挑战类型: {challenge_type}")
                
                if is_wildcard and challenge_type == 'http-01':
                    print("  ❌ 错误：通配符域名不应该使用http-01挑战")
                elif is_wildcard and challenge_type == 'dns-01':
                    print("  ✅ 正确：通配符域名使用dns-01挑战")
    
    return True

if __name__ == "__main__":
    print("🚀 开始通配符域名挑战类型测试")
    print(f"服务器URL: {DEFAULT_BASE_URL}")
    
    success = test_wildcard_challenge_types()
    
    if success:
        print("\n✅ 测试完成")
    else:
        print("\n❌ 测试失败")