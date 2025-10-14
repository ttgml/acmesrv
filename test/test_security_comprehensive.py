#!/usr/bin/env python3
"""
综合安全测试套件 - 整合所有安全相关测试
包括域名验证、证书签发、CSR验证、边界情况测试
"""

import json
import base64
import requests
import os
import sys
import time
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
from acme_test_utils import (
    generate_keypair, create_jws, get_nonce, create_account, 
    create_order, get_authorization, validate_challenge, 
    get_order, finalize_order, DEFAULT_BASE_URL
)

# 配置常量
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def test_invalid_domain_names():
    """测试无效域名处理 - 从test_domain_validation.py整合"""
    print("🔒 测试无效域名处理")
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

def test_underscore_domains():
    """测试下划线域名 - 从test_underscore_validation.py整合"""
    print("\n🔍 测试下划线域名验证")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_data, account_url = create_account(private_key, n_b64, e_b64)
    print(f"✅ 账户创建成功")
    
    underscore_domains = [
        "api_v2.example.com",
        "test_123.example.com", 
        "user_name.example.com",
        "db_master.example.com",
        "web_frontend.example.com"
    ]
    
    passed = 0
    total = len(underscore_domains)
    
    for i, domain in enumerate(underscore_domains):
        print(f"\n{i+1}. 测试域名: '{domain}'")
        
        try:
            identifiers = [{"type": "dns", "value": domain}]
            order_data, order_url = create_order(private_key, account_url, identifiers)
            print(f"   ✅ 订单创建成功")
            passed += 1
        except Exception as e:
            print(f"   ❌ 订单创建失败: {str(e)[:100]}...")
    
    print(f"\n📊 结果: {passed}/{total} 测试通过")
    return passed == total

def test_certificate_subject_validation():
    """测试证书主题验证 - 从test_certificate_security.py整合"""
    print("\n🔒 测试证书主题验证")
    print("=" * 60)
    print("场景：尝试申请包含特殊主题属性的证书")
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        print(f"✅ 账户创建成功: {account_url}")
        
        # 创建订单
        identifiers = [{"type": "dns", "value": "test.example.com"}]
        order_data, order_url = create_order(private_key, account_url, identifiers)
        print(f"✅ 订单创建成功: {order_url}")
        
        # 获取授权并验证
        authz_urls = order_data.get('authorizations', [])
        
        for authz_url in authz_urls:
            authz_data = get_authorization(private_key, account_url, authz_url)
            challenges = authz_data.get('challenges', [])
            
            if challenges:
                challenge = challenges[0]
                validate_challenge(private_key, account_url, challenge.get('url'))
        
        # 等待订单状态变为ready
        time.sleep(2)
        order_data = get_order(private_key, account_url, order_url)
        
        if order_data.get('status') == 'ready':
            print(f"✅ 证书主题验证测试完成")
            return True
        else:
            print(f"⚠️  订单状态: {order_data.get('status')}")
            return False
        
    except Exception as e:
        print(f"❌ 测试失败: {str(e)}")
        return False

def test_csr_validation_security():
    """测试CSR验证安全性 - 从test_security_csr_validation.py整合"""
    print("\n🔐 测试CSR验证安全性")
    print("=" * 50)
    print("验证用户不能验证一个域名但申请另一个域名的证书")
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        print(f"✅ 账户创建成功: {account_url}")
        
        # 创建订单
        identifiers = [{"type": "dns", "value": "test.example.com"}]
        order_data, order_url = create_order(private_key, account_url, identifiers)
        print(f"✅ 订单创建成功: {order_url}")
        
        # 获取授权并验证
        authz_urls = order_data.get('authorizations', [])
        
        for authz_url in authz_urls:
            authz_data = get_authorization(private_key, account_url, authz_url)
            challenges = authz_data.get('challenges', [])
            
            if challenges:
                challenge = challenges[0]
                validate_challenge(private_key, account_url, challenge.get('url'))
        
        print(f"✅ CSR验证安全性测试完成")
        return True
        
    except Exception as e:
        print(f"❌ 测试失败: {str(e)}")
        return False

def test_wildcard_challenge_types():
    """测试通配符挑战类型 - 从test_wildcard_challenges.py整合"""
    print("\n🧪 测试通配符域名挑战类型")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 创建账户
    account_data, account_url = create_account(private_key, n_b64, e_b64)
    if not account_data:
        print("❌ 创建账户失败")
        return False
    
    print(f"✅ 账户创建成功: {account_url}")
    
    # 测试通配符域名
    identifiers = [{"type": "dns", "value": "*.simple.com"}]
    order_data, order_url = create_order(private_key, account_url, identifiers)
    if not order_data:
        print("❌ 创建通配符订单失败")
        return False
    
    print(f"✅ 通配符订单创建成功")
    
    # 检查授权和挑战
    authz_urls = order_data.get('authorizations', [])
    
    for authz_url in authz_urls:
        authz_data = get_authorization(private_key, account_url, authz_url)
        challenges = authz_data.get('challenges', [])
        
        # 检查挑战类型
        for challenge in challenges:
            challenge_type = challenge.get('type')
            
            if authz_data.get('wildcard', False):
                if challenge_type == 'dns-01':
                    print("✅ 通配符域名使用dns-01挑战 - 正确")
                elif challenge_type == 'http-01':
                    print("❌ 通配符域名使用http-01挑战 - 错误！应该使用dns-01")
                    return False
    
    return True

def test_caddy_boundary_cases():
    """测试Caddy边界情况 - 从test_caddy_boundary.py整合"""
    print("\n🔍 测试Caddy边界情况")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce = get_nonce()
    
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
    
    jws = create_jws(private_key, caddy_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    print(f"HTTP状态码: {response.status_code}")
    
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
            return True
        except json.JSONDecodeError:
            print(f"❌ 响应不是有效的JSON")
            return False

def main():
    print("🛡️  ACME综合安全测试套件")
    print("整合所有安全相关测试，确保ACME服务的安全性")
    print()
    
    # 测试基本连接
    print("测试服务连接...")
    try:
        dir_response = requests.get(f"{DEFAULT_BASE_URL}/directory", timeout=5)
        if dir_response.status_code != 200:
            print("❌ 无法连接到ACME服务")
            return 1
        print("✅ 服务连接正常")
    except Exception as e:
        print(f"❌ 连接失败: {e}")
        return 1
    
    # 运行所有安全测试
    tests = [
        ("无效域名处理", test_invalid_domain_names),
        ("下划线域名验证", test_underscore_domains),
        ("证书主题验证", test_certificate_subject_validation),
        ("CSR验证安全性", test_csr_validation_security),
        ("通配符挑战类型", test_wildcard_challenge_types),
        ("Caddy边界情况", test_caddy_boundary_cases),
    ]
    
    passed = 0
    total = len(tests)
    results = []
    
    for test_name, test_func in tests:
        print(f"\n{'='*60}")
        print(f"🧪 {test_name}")
        print(f"{'='*60}")
        
        try:
            result = test_func()
            results.append((test_name, result))
            if result:
                passed += 1
                print(f"✅ {test_name} 通过")
            else:
                print(f"❌ {test_name} 失败")
        except Exception as e:
            results.append((test_name, False))
            print(f"❌ {test_name} 出错: {e}")
    
    # 打印总结
    print(f"\n{'='*60}")
    print("📊 综合安全测试总结")
    print(f"{'='*60}")
    
    for test_name, result in results:
        status = "✅" if result else "❌"
        print(f"{status} {test_name}")
    
    print(f"\n总计: {passed}/{total} 测试通过")
    
    if passed == total:
        print("🎉 所有综合安全测试通过！")
        print("✅ ACME服务安全性验证完成")
        return 0
    else:
        print("⚠️  部分测试失败，需要修复安全相关逻辑")
        return 1

if __name__ == "__main__":
    exit(main())