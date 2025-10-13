#!/usr/bin/env python3
"""
域名合规性测试 - 检查各种域名验证问题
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
    
    jws = create_jws(private_key, account_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code not in [200, 201]:
        raise Exception(f"账户创建失败: {response.status_code} - {response.text}")
    
    return response.json(), response.headers.get('Location')

def create_order(private_key, account_url, identifiers):
    """创建订单"""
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
        raise Exception(f"订单创建失败: {response.status_code} - {response.text}")
    
    return response.json(), response.headers.get('Location')

def test_invalid_domain_names():
    """测试无效域名"""
    print("🔍 测试无效域名验证")
    print("=" * 50)
    
    invalid_domains = [
        "",  # 空域名
        "a" * 256 + ".com",  # 超长域名 (>253字符)
        "test..com",  # 连续点号
        ".com",  # 以点号开始
        "test.com.",  # 以点号结束
        "test-.com",  # 标签以连字符结束
        "-test.com",  # 标签以连字符开始
        "test space.com",  # 包含空格
        "test\ttab.com",  # 包含制表符
        "test\nnewline.com",  # 包含换行符
        "test@.com",  # 包含特殊字符
        "test#.com",  # 包含特殊字符
        "test$.com",  # 包含特殊字符
        "test%.com",  # 包含特殊字符
        "test^.com",  # 包含特殊字符
        "test&.com",  # 包含特殊字符
        "test*.com",  # 包含星号（不在开头）
        "*",  # 只有星号
        "*.",  # 星号加点
        "*.",  # 通配符无域名
        "test.c",  # 顶级域太短
        "test.123",  # 数字顶级域
        "test.xn--invalid",  # 无效的punycode
    ]
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_data, account_url = create_account(private_key, n_b64, e_b64)
    print(f"✅ 账户创建成功")
    
    passed_tests = 0
    total_tests = len(invalid_domains)
    
    for i, domain in enumerate(invalid_domains):
        print(f"\n{i+1}. 测试域名: '{domain}'")
        
        try:
            identifiers = [{"type": "dns", "value": domain}]
            order_data, order_url = create_order(private_key, account_url, identifiers)
            print(f"   ❌ 不应该成功：订单被创建")
            
        except Exception as e:
            error_msg = str(e)
            if "Example.com" in str(identifiers) and "invalid character" not in error_msg:
                # 大小写混合应该被接受，如果失败则是错误
                print(f"   ❌ 不应该失败：域名大小写不应该导致错误")
            else:
                print(f"   ✅ 正确拒绝：{error_msg[:100]}...")
                passed_tests += 1
    
    print(f"\n📊 结果: {passed_tests}/{total_tests} 测试通过")
    return passed_tests == total_tests

def test_valid_domain_names():
    """测试有效域名"""
    print("\n✅ 测试有效域名验证")
    print("=" * 50)
    
    valid_domains = [
        "example.com",
        "sub.example.com",
        "deep.sub.example.com",
        "a.co",
        "x.y.z.example.com",
        "test-site.org",
        # "api_v2.example.com",  # 下划线不符合RFC标准，应该被拒绝
        "*.example.com",  # 通配符
        "*.sub.example.com",  # 子域通配符
        "test123.com",
        "123test.com",
        "test-123.com",
        "123-test.com",
        "xn--e1afmkfd.xn--p1ai",  # punycode (пример.рф)
        "a" * 63 + ".com",  # 最大标签长度
        "test." + "a" * 60 + ".com",  # 长但不超限
    ]
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_data, account_url = create_account(private_key, n_b64, e_b64)
    print(f"✅ 账户创建成功")
    
    passed_tests = 0
    total_tests = len(valid_domains)
    
    for i, domain in enumerate(valid_domains):
        print(f"\n{i+1}. 测试域名: '{domain}'")
        
        try:
            identifiers = [{"type": "dns", "value": domain}]
            order_data, order_url = create_order(private_key, account_url, identifiers)
            print(f"   ✅ 正确接受：订单创建成功")
            passed_tests += 1
            
        except Exception as e:
            print(f"   ❌ 不应该失败：{str(e)[:100]}...")
    
    print(f"\n📊 结果: {passed_tests}/{total_tests} 测试通过")
    return passed_tests == total_tests

def test_special_domain_cases():
    """测试特殊域名情况"""
    print("\n🔧 测试特殊域名情况")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_data, account_url = create_account(private_key, n_b64, e_b64)
    print(f"✅ 账户创建成功")
    
    test_cases = [
        # 多个域名混合
        [{"type": "dns", "value": "valid.com"}, {"type": "dns", "value": "invalid..com"}],
        # 重复域名
        [{"type": "dns", "value": "example.com"}, {"type": "dns", "value": "example.com"}],
        # 大小写混合（应该被接受，域名不区分大小写）
        [{"type": "dns", "value": "Example.com"}],
        # IDN域名
        [{"type": "dns", "value": "测试.中国"}],
    ]
    
    passed_tests = 0
    
    for i, identifiers in enumerate(test_cases):
        print(f"\n{i+1}. 测试标识符: {identifiers}")
        
        try:
            order_data, order_url = create_order(private_key, account_url, identifiers)
            # 大小写混合应该被接受
            if len(identifiers) == 1 and identifiers[0]['value'] == 'Example.com':
                print(f"   ✅ 正确接受：域名大小写不敏感")
                passed_tests += 1
            else:
                print(f"   ⚠️  订单被创建 - 需要进一步验证是否合理")
                
            # 检查订单详情
            authz_urls = order_data.get('authorizations', [])
            print(f"   授权数量: {len(authz_urls)}")
            
        except Exception as e:
            print(f"   ✅ 正确拒绝：{str(e)[:100]}...")
            passed_tests += 1
    
    print(f"\n📊 结果: {passed_tests}/{len(test_cases)} 测试通过")
    return passed_tests == len(test_cases)

def main():
    print("🛡️  ACME域名合规性验证测试")
    print("检查各种域名格式的验证逻辑")
    print()
    
    test1_passed = test_invalid_domain_names()
    test2_passed = test_valid_domain_names()
    test3_passed = test_special_domain_cases()
    
    print("\n" + "=" * 60)
    print("📊 最终测试总结")
    print("=" * 60)
    
    total_passed = sum([test1_passed, test2_passed, test3_passed])
    total_tests = 3
    
    print(f"无效域名测试: {'✅' if test1_passed else '❌'}")
    print(f"有效域名测试: {'✅' if test2_passed else '❌'}")
    print(f"特殊情况测试: {'✅' if test3_passed else '❌'}")
    print(f"\n总计: {total_passed}/{total_tests} 测试类别通过")
    
    if total_passed == total_tests:
        print("🎉 所有域名合规性测试通过！")
        return 0
    else:
        print("⚠️  部分测试失败，需要修复域名验证逻辑")
        return 1

if __name__ == "__main__":
    exit(main())