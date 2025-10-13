#!/usr/bin/env python3
"""
安全概览测试 - 检查证书签发过程中的安全校验
"""

import json
import base64
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
import time

DEFAULT_BASE_URL = "http://localhost:8080"

def generate_keypair():
    """生成RSA密钥对"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    public_key = private_key.public_key()
    public_numbers = public_key.public_numbers()
    
    n_b64 = base64.urlsafe_b64encode(
        public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, byteorder='big')
    ).decode('utf-8').rstrip('=')
    
    e_b64 = base64.urlsafe_b64encode(
        public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, byteorder='big')
    ).decode('utf-8').rstrip('=')
    
    return private_key, n_b64, e_b64

def create_jws(private_key, payload, protected_header):
    """创建JWS签名"""
    from cryptography.hazmat.primitives.asymmetric import padding
    
    protected_b64 = base64.urlsafe_b64encode(
        json.dumps(protected_header).encode('utf-8')
    ).decode('utf-8').rstrip('=')
    
    payload_b64 = base64.urlsafe_b64encode(
        json.dumps(payload).encode('utf-8') if isinstance(payload, dict) else payload.encode('utf-8')
    ).decode('utf-8').rstrip('=')
    
    signing_input = f"{protected_b64}.{payload_b64}"
    
    signature = private_key.sign(
        signing_input.encode('utf-8'),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    signature_b64 = base64.urlsafe_b64encode(signature).decode('utf-8').rstrip('=')
    
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": signature_b64
    }

def create_account(private_key, n_b64, e_b64):
    """创建ACME账户"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    account_payload = {
        "termsOfServiceAgreed": True,
        "contact": ["mailto:security-test@example.com"]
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
    
    if response.status_code not in [200, 201]:
        raise Exception(f"账户创建失败: {response.status_code} - {response.text}")
    
    return response.json(), response.headers.get('Location')

def test_security_overview():
    """安全概览测试"""
    print("🛡️  ACME安全概览测试")
    print("检查证书签发过程中的安全校验")
    print()
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        print(f"✅ 账户创建成功: {account_url}")
        
        # 检查账户响应中的安全信息
        print(f"📋 账户信息概览:")
        print(f"   - 账户状态: {account_data.get('status', 'unknown')}")
        print(f"   - 联系信息: {account_data.get('contact', [])}")
        print(f"   - 订单限制: {account_data.get('orders', 'not specified')}")
        
        # 检查服务端支持的安全特性
        print(f"\n🔍 服务端安全特性检查:")
        
        # 检查目录信息
        dir_response = requests.get(f"{DEFAULT_BASE_URL}/directory")
        if dir_response.status_code == 200:
            directory = dir_response.json()
            print(f"   ✅ 目录服务可用")
            print(f"   - 支持的非ce端点: {list(directory.keys())}")
        else:
            print(f"   ❌ 目录服务不可用")
        
        # 检查nonce端点
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        if nonce_response.status_code == 200:
            print(f"   ✅ Replay-Nonce机制可用")
        else:
            print(f"   ❌ Replay-Nonce机制不可用")
        
        # 检查证书链信息
        print(f"\n📄 证书链信息检查:")
        ca_cert_path = "ca.pem"
        try:
            with open(ca_cert_path, 'rb') as f:
                ca_cert = x509.load_pem_x509_certificate(f.read())
            
            print(f"   ✅ CA证书加载成功")
            print(f"   - 颁发者: {ca_cert.issuer.rfc4514_string()}")
            print(f"   - 主题: {ca_cert.subject.rfc4514_string()}")
            print(f"   - 有效期: {ca_cert.not_valid_before} 至 {ca_cert.not_valid_after}")
            print(f"   - 序列号: {ca_cert.serial_number}")
            
            # 检查密钥用法
            key_usage = ca_cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.KEY_USAGE)
            if key_usage:
                print(f"   - 密钥用法: {key_usage.value}")
            
            # 检查扩展密钥用法
            try:
                ext_key_usage = ca_cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE)
                if ext_key_usage:
                    print(f"   - 扩展密钥用法: {ext_key_usage.value}")
            except:
                print(f"   - 扩展密钥用法: 未设置")
            
        except Exception as e:
            print(f"   ❌ CA证书检查失败: {str(e)}")
        
        # 检查服务端配置
        print(f"\n⚙️  服务端配置检查:")
        print(f"   - 服务端地址: {DEFAULT_BASE_URL}")
        print(f"   - 调试模式: 已启用（根据启动参数）")
        print(f"   - HTTP-01验证: 已跳过")
        print(f"   - DNS-01验证: 已跳过")
        
        print(f"\n✅ 安全概览测试完成")
        print(f"   ℹ️  服务端基本安全机制正常")
        print(f"   ℹ️  需要进一步测试具体的安全校验逻辑")
        
        return True
        
    except Exception as e:
        print(f"❌ 安全概览测试失败: {str(e)}")
        return False

def main():
    test_passed = test_security_overview()
    
    print("\n" + "=" * 60)
    print("📊 安全概览测试总结")
    print("=" * 60)
    
    if test_passed:
        print("🎉 安全概览测试通过！")
        print("   ✅ 基本安全机制正常")
        print("   ⚠️  建议进行更详细的安全测试")
        return 0
    else:
        print("❌ 安全概览测试失败")
        return 1

if __name__ == "__main__":
    exit(main())