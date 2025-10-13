#!/usr/bin/env python3
"""
测试Caddy原始问题的边界情况
"""
import base64
import json
import requests
import sys
import os
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

# 配置常量
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def generate_keypair():
    """生成RSA密钥对"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    public_key = private_key.public_key()
    public_numbers = public_key.public_numbers()
    
    n = public_numbers.n
    e = public_numbers.e
    
    n_bytes = n.to_bytes((n.bit_length() + 7) // 8, byteorder='big')
    e_bytes = e.to_bytes((e.bit_length() + 7) // 8, byteorder='big')
    
    n_b64 = base64.urlsafe_b64encode(n_bytes).decode().rstrip('=')
    e_b64 = base64.urlsafe_b64encode(e_bytes).decode().rstrip('=')
    
    return private_key, n_b64, e_b64

def create_jws(private_key, payload, protected_header):
    """创建JWS"""
    protected_json = json.dumps(protected_header, separators=(',', ':'))
    protected_b64 = base64.urlsafe_b64encode(protected_json.encode()).decode().rstrip('=')
    
    payload_json = json.dumps(payload, separators=(',', ':'))
    payload_b64 = base64.urlsafe_b64encode(payload_json.encode()).decode().rstrip('=')
    
    signing_input = f"{protected_b64}.{payload_b64}"
    
    signature = private_key.sign(
        signing_input.encode('utf-8'),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    signature_b64 = base64.urlsafe_b64encode(signature).decode().rstrip('=')
    
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": signature_b64
    }

def test_caddy_original_payload():
    """测试Caddy原始payload格式"""
    print("🔍 测试Caddy原始payload格式")
    print("=" * 50)
    
    # 生成密钥
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # Caddy原始payload格式：包含空status字段
    caddy_payload = {
        "status": "",  # 这是Caddy发送的空status字段
        "contact": ["mailto:bot@sout.ltd"],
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
    
    print(f"Caddy原始payload: {json.dumps(caddy_payload)}")
    
    jws = create_jws(private_key, caddy_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"HTTP状态码: {response.status_code}")
    print(f"Content-Type: {response.headers.get('Content-Type', 'N/A')}")
    print(f"响应体: {response.text}")
    
    # 验证响应
    if response.text.strip() == "":
        print("❌ 响应体为空！原始问题仍存在")
        return False
    elif response.text.strip() == "{}":
        print("⚠️  响应体为空的JSON对象{}")
        return True
    else:
        try:
            response_data = response.json()
            print(f"✅ 响应是有效的JSON")
            
            # 检查关键字段
            if 'status' in response_data:
                print(f"✅ 账户状态: {response_data['status']}")
            if 'id' in response_data:
                print(f"✅ 账户ID: {response_data['id']}")
            if 'contact' in response_data:
                print(f"✅ 联系信息: {response_data['contact']}")
            
            return True
        except json.JSONDecodeError:
            print(f"❌ 响应不是有效的JSON")
            return False

def test_only_return_existing():
    """测试onlyReturnExisting场景"""
    print("\n🔍 测试onlyReturnExisting场景")
    print("=" * 50)
    
    # 生成密钥
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # onlyReturnExisting payload
    existing_payload = {
        "onlyReturnExisting": True,
        "contact": ["mailto:existing@example.com"],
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
    
    jws = create_jws(private_key, existing_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"HTTP状态码: {response.status_code}")
    print(f"响应体: '{response.text}'")
    
    # 这个场景下，如果账户不存在，应该返回200和{}
    if response.status_code == 200:
        if response.text.strip() == "{}":
            print("✅ onlyReturnExisting响应符合预期（账户不存在）")
            return True
        elif response.text.strip():
            try:
                response.json()
                print("✅ onlyReturnExisting响应符合预期（账户存在）")
                return True
            except:
                print("❌ 响应格式错误")
                return False
        else:
            print("❌ 响应体为空")
            return False
    else:
        print(f"⚠️  非200状态码: {response.status_code}")
        return False

def main():
    """主测试函数"""
    try:
        print("Caddy原始问题边界测试")
        print("测试修复后的服务端是否能正确处理各种边界情况")
        print()
        
        # 测试基本连接
        print("测试服务连接...")
        dir_response = requests.get(f"{DEFAULT_BASE_URL}/directory", timeout=5)
        if dir_response.status_code != 200:
            print("❌ 无法连接到ACME服务")
            return 1
            
        print("✅ 服务连接正常")
        
        # 运行测试
        success1 = test_caddy_original_payload()
        success2 = test_only_return_existing()
        
        print("\n" + "=" * 60)
        print("边界测试结果:")
        if success1 and success2:
            print("✅ 所有边界测试通过！")
            print("✅ Caddy原始payload格式处理正确")
            print("✅ onlyReturnExisting场景处理正确")
            print("✅ 修复完全有效")
            return 0
        else:
            print("❌ 部分边界测试失败")
            return 1
            
    except Exception as e:
        print(f"❌ 测试出错: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main())