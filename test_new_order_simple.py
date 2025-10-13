#!/usr/bin/env python3
"""
简化测试，验证new-order端点的时间字段修复
"""

import json
import requests
import base64
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
import os

# 配置常量 - 从环境变量获取服务器URL，默认值为 http://localhost:8080
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def generate_keypair():
    """生成RSA密钥对用于测试"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # 获取公钥参数
    public_key = private_key.public_key()
    public_numbers = public_key.public_numbers()
    
    # 转换为Base64URL编码
    n = public_numbers.n
    e = public_numbers.e
    
    # 转换为字节并Base64URL编码
    n_bytes = n.to_bytes((n.bit_length() + 7) // 8, byteorder='big')
    e_bytes = e.to_bytes((e.bit_length() + 7) // 8, byteorder='big')
    
    n_b64 = base64.urlsafe_b64encode(n_bytes).decode('ascii').rstrip('=')
    e_b64 = base64.urlsafe_b64encode(e_bytes).decode('ascii').rstrip('=')
    
    return private_key, n_b64, e_b64

def create_jws(private_key, payload, protected_header):
    """创建JWS签名"""
    # 编码payload
    payload_json = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    payload_b64 = base64.urlsafe_b64encode(payload_json).decode('ascii').rstrip('=')
    
    # 编码protected header
    protected_json = json.dumps(protected_header, separators=(',', ':')).encode('utf-8')
    protected_b64 = base64.urlsafe_b64encode(protected_json).decode('ascii').rstrip('=')
    
    # 创建签名数据
    signature_input = f"{protected_b64}.{payload_b64}"
    
    # 签名
    signature = private_key.sign(
        signature_input.encode('utf-8'),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    signature_b64 = base64.urlsafe_b64encode(signature).decode('ascii').rstrip('=')
    
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": signature_b64
    }

def test_new_order_empty_time_fields():
    """测试new-order端点，验证空时间字段处理"""
    print("🔍 测试new-order端点（空时间字段）")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 创建账户
    print("1. 创建账户...")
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
        print(f"❌ 账户创建失败: {response.status_code}")
        return False
    
    print(f"✅ 账户创建成功")
    
    # 创建订单（不包含时间字段）
    print("\n2. 创建订单（不包含时间字段）...")
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    order_payload = {
        "identifiers": [
            {
                "type": "dns",
                "value": "test.example.com"
            }
        ]
    }
    
    protected_header["url"] = f"{DEFAULT_BASE_URL}/new-order"
    protected_header["nonce"] = nonce
    
    jws = create_jws(private_key, order_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-order",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"HTTP状态码: {response.status_code}")
    
    if response.status_code == 201:
        order_data = response.json()
        print(f"订单响应: {json.dumps(order_data, indent=2)}")
        
        # 关键验证：检查是否包含空的时间字段
        has_not_before = "notBefore" in order_data
        has_not_after = "notAfter" in order_data
        
        if has_not_before:
            print(f"⚠️  响应包含notBefore字段: '{order_data['notBefore']}'")
            if order_data['notBefore'] == "":
                print("❌ 发现空的notBefore字段！这会导致Caddy解析错误")
                return False
        else:
            print("✅ 响应不包含notBefore字段（符合预期）")
            
        if has_not_after:
            print(f"⚠️  响应包含notAfter字段: '{order_data['notAfter']}'")
            if order_data['notAfter'] == "":
                print("❌ 发现空的notAfter字段！这会导致Caddy解析错误")
                return False
        else:
            print("✅ 响应不包含notAfter字段（符合预期）")
        
        print("\n🎉 修复验证成功！空时间字段问题已解决")
        print("Caddy应该不会再遇到时间解析错误")
        return True
    else:
        print(f"❌ 订单创建失败: {response.text}")
        return False

def main():
    """主测试函数"""
    print("🚀 验证new-order端点时间字段修复")
    print("=" * 60)
    print("问题：Caddy报告 'parsing time \"\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"\" as \"2006\"'")
    print("原因：服务端返回了空字符串的时间字段，但Caddy期望有效的时间格式或不存在该字段")
    print("修复：只在时间字段不为空时包含在JSON响应中")
    print("=" * 60)
    
    try:
        result = test_new_order_empty_time_fields()
        
        print("\n" + "=" * 60)
        if result:
            print("✅ 修复验证通过！问题已解决")
        else:
            print("❌ 修复验证失败，需要进一步检查")
            
        return result
            
    except Exception as e:
        print(f"\n❌ 测试执行失败: {e}")
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)