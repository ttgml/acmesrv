#!/usr/bin/env python3
"""
测试ACME new-account端点的边界情况和潜在问题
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

def test_empty_payload():
    """测试空payload"""
    print("🔍 测试空payload")
    print("=" * 30)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # 空payload
    empty_payload = {}
    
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
    
    jws = create_jws(private_key, empty_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"HTTP状态码: {response.status_code}")
    print(f"响应体: '{response.text}'")
    
    if response.status_code == 400:
        print("✅ 正确处理了空payload（缺少必需字段）")
        return True
    else:
        print(f"⚠️  未正确处理空payload")
        return False

def test_malformed_contact():
    """测试格式错误的contact"""
    print("\n🔍 测试格式错误的contact")
    print("=" * 30)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # 格式错误的contact（不是数组）
    malformed_payload = {
        "contact": "mailto:invalid@example.com",  # 应该是数组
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
    
    jws = create_jws(private_key, malformed_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"HTTP状态码: {response.status_code}")
    print(f"响应体: '{response.text}'")
    
    if response.status_code == 400:
        print("✅ 正确拒绝了格式错误的contact")
        return True
    else:
        print(f"⚠️  未正确处理格式错误的contact")
        return False

def test_missing_terms_agreed():
    """测试缺少termsOfServiceAgreed"""
    print("\n🔍 测试缺少termsOfServiceAgreed")
    print("=" * 30)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # 缺少termsOfServiceAgreed
    missing_terms_payload = {
        "contact": ["mailto:test@example.com"]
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
    
    jws = create_jws(private_key, missing_terms_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"HTTP状态码: {response.status_code}")
    print(f"响应体: '{response.text}'")
    
    if response.status_code in [201, 400]:
        print("✅ 正确处理了缺少termsOfServiceAgreed的情况")
        return True
    else:
        print(f"⚠️  未正确处理缺少termsOfServiceAgreed的情况")
        return False

def test_duplicate_account():
    """测试重复创建账户"""
    print("\n🔍 测试重复创建账户")
    print("=" * 30)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    payload = {
        "contact": ["mailto:duplicate@example.com"],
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
    
    jws = create_jws(private_key, payload, protected_header)
    
    # 第一次创建
    response1 = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"第一次创建 - HTTP状态码: {response1.status_code}")
    
    # 获取新的nonce用于第二次请求
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    protected_header["nonce"] = nonce
    
    jws = create_jws(private_key, payload, protected_header)
    
    # 第二次创建（应该返回已存在账户的信息）
    response2 = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"第二次创建 - HTTP状态码: {response2.status_code}")
    print(f"第二次响应体: '{response2.text}'")
    
    if response2.status_code == 200:
        print("✅ 正确处理了重复账户创建")
        return True
    else:
        print(f"⚠️  未正确处理重复账户创建")
        return False

def main():
    """主测试函数"""
    try:
        print("ACME new-account边界情况测试")
        print("=" * 50)
        
        # 测试基本连接
        print("测试服务连接...")
        dir_response = requests.get(f"{DEFAULT_BASE_URL}/directory", timeout=5)
        if dir_response.status_code != 200:
            print("❌ 无法连接到ACME服务")
            return 1
        
        print("✅ 服务连接正常")
        print()
        
        # 运行所有测试
        tests = [
            test_empty_payload,
            test_malformed_contact,
            test_missing_terms_agreed,
            test_duplicate_account
        ]
        
        passed = 0
        total = len(tests)
        
        for test in tests:
            if test():
                passed += 1
        
        print(f"\n{'=' * 50}")
        print(f"边界测试结果: {passed}/{total} 通过")
        
        if passed == total:
            print("✅ 所有边界测试通过！")
            return 0
        else:
            print("⚠️  部分测试失败，可能存在边界情况处理不当")
            return 1
            
    except Exception as e:
        print(f"❌ 测试出错: {e}")
        import traceback
        traceback.print_exc()
        return 1

if __name__ == "__main__":
    sys.exit(main())