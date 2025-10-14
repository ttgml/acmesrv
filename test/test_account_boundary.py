#!/usr/bin/env python3
"""
账户边界测试套件 - 整合所有账户相关边界测试
包括新账户创建、边界情况、重复账户等测试
"""

import json
import base64
import requests
import os
import sys
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from acme_test_utils import generate_keypair, create_jws, get_nonce, DEFAULT_BASE_URL

# 配置常量
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def test_empty_payload():
    """测试空payload - 从test_new_account_edge_cases.py整合"""
    print("🔍 测试空payload")
    print("=" * 30)
    
    private_key, n_b64, e_b64 = generate_keypair()
    nonce = get_nonce()
    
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
    """测试格式错误的contact - 从test_new_account_edge_cases.py整合"""
    print("\n🔍 测试格式错误的contact")
    print("=" * 30)
    
    private_key, n_b64, e_b64 = generate_keypair()
    nonce = get_nonce()
    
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
    """测试缺少termsOfServiceAgreed - 从test_new_account_edge_cases.py整合"""
    print("\n🔍 测试缺少termsOfServiceAgreed")
    print("=" * 30)
    
    private_key, n_b64, e_b64 = generate_keypair()
    nonce = get_nonce()
    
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
    """测试重复创建账户 - 从test_new_account_edge_cases.py整合"""
    print("\n🔍 测试重复创建账户")
    print("=" * 30)
    
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce = get_nonce()
    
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
    nonce = get_nonce()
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

def test_caddy_original_payload():
    """测试Caddy原始payload格式 - 从test_caddy_boundary.py整合"""
    print("\n🔍 测试Caddy原始payload格式")
    print("=" * 50)
    
    # 生成密钥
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
    """测试onlyReturnExisting场景 - 从test_caddy_boundary.py整合"""
    print("\n🔍 测试onlyReturnExisting场景")
    print("=" * 50)
    
    # 生成密钥
    private_key, n_b64, e_b64 = generate_keypair()
    
    # 获取nonce
    nonce = get_nonce()
    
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
    print("👤 ACME账户边界测试套件")
    print("测试账户创建相关的各种边界情况和验证逻辑")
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
    
    # 运行所有账户边界测试
    tests = [
        ("空payload处理", test_empty_payload),
        ("格式错误contact", test_malformed_contact),
        ("缺少服务条款同意", test_missing_terms_agreed),
        ("重复账户创建", test_duplicate_account),
        ("Caddy原始payload", test_caddy_original_payload),
        ("onlyReturnExisting", test_only_return_existing),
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
    print("📊 账户边界测试总结")
    print(f"{'='*60}")
    
    for test_name, result in results:
        status = "✅" if result else "❌"
        print(f"{status} {test_name}")
    
    print(f"\n总计: {passed}/{total} 测试通过")
    
    if passed == total:
        print("🎉 所有账户边界测试通过！")
        print("✅ ACME服务账户创建逻辑完整")
        return 0
    else:
        print("⚠️  部分测试失败，需要修复账户创建逻辑")
        return 1

if __name__ == "__main__":
    exit(main())