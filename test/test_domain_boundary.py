#!/usr/bin/env python3
"""
域名边界测试套件 - 整合所有域名相关边界测试
包括通配符域名、下划线域名、无效域名等边界情况
"""

import json
import base64
import requests
import os
import sys
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
from acme_test_utils import (
    generate_keypair, create_jws, get_nonce, create_account, 
    create_order, get_authorization, DEFAULT_BASE_URL
)

# 配置常量
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def test_wildcard_domain_scenarios():
    """测试通配符域名场景 - 从test_comprehensive_wildcard.py整合"""
    print("🌟 测试通配符域名场景")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_data, account_url = create_account(private_key, n_b64, e_b64)
    print(f"✅ 账户创建成功")
    
    # 定义测试场景
    scenarios = [
        {
            "name": "普通域名",
            "identifiers": [{"type": "dns", "value": "simple.example.com"}],
            "expected_challenges": ["http-01", "dns-01"]
        },
        {
            "name": "通配符域名", 
            "identifiers": [{"type": "dns", "value": "*.simple.com"}],
            "expected_challenges": ["dns-01"]
        },
        {
            "name": "混合域名",
            "identifiers": [
                {"type": "dns", "value": "*.simple.com"},
                {"type": "dns", "value": "simple.com"}
            ],
            "expected_challenges": ["dns-01", "http-01"]
        },
        {
            "name": "多个普通域名",
            "identifiers": [
                {"type": "dns", "value": "a.simple.com"},
                {"type": "dns", "value": "b.simple.com"}
            ],
            "expected_challenges": ["http-01", "dns-01"]
        },
        {
            "name": "多个通配符域名",
            "identifiers": [
                {"type": "dns", "value": "*.a.simple.com"},
                {"type": "dns", "value": "*.b.simple.com"}
            ],
            "expected_challenges": ["dns-01"]
        }
    ]
    
    passed_tests = 0
    total_tests = len(scenarios)
    
    for i, scenario in enumerate(scenarios):
        print(f"\n{i+1}. {scenario['name']}")
        print(f"   域名: {scenario['identifiers']}")
        
        try:
            order_data, order_url = create_order(private_key, account_url, scenario['identifiers'])
            print(f"   ✅ 订单创建成功")
            
            # 检查授权和挑战
            authz_urls = order_data.get('authorizations', [])
            challenge_types = []
            
            for authz_url in authz_urls:
                authz_data = get_authorization(private_key, account_url, authz_url)
                challenges = authz_data.get('challenges', [])
                
                for challenge in challenges:
                    challenge_type = challenge.get('type')
                    challenge_types.append(challenge_type)
            
            # 检查挑战类型是否符合预期
            expected = scenario['expected_challenges']
            if all(challenge in challenge_types for challenge in expected):
                print(f"   ✅ 挑战类型正确: {challenge_types}")
                passed_tests += 1
            else:
                print(f"   ❌ 挑战类型错误: {challenge_types}, 期望: {expected}")
                
        except Exception as e:
            print(f"   ❌ 订单创建失败: {str(e)[:100]}...")
    
    print(f"\n📊 通配符场景结果: {passed_tests}/{total_tests} 测试通过")
    return passed_tests == total_tests

def test_underscore_domain_validation():
    """测试下划线域名验证 - 从test_underscore_validation.py整合"""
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
    
    print(f"\n📊 下划线域名结果: {passed}/{total} 测试通过")
    return passed == total

def test_invalid_domain_boundaries():
    """测试无效域名边界 - 从test_comprehensive_security.py整合"""
    print("\n❌ 测试无效域名边界")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_data, account_url = create_account(private_key, n_b64, e_b64)
    print(f"✅ 账户创建成功")
    
    invalid_domains = [
        "",  # 空域名
        "a" * 300,  # 超长域名
        "test..com",  # 连续点号
        "test.com.",  # 尾部点号
        ".test.com",  # 头部点号
        "test.-com.com",  # 标签以连字符开始
        "test.com-.com",  # 标签以连字符结束
        "test.com",  # 空格
        "test@.com",  # @符号
        "test#.com",  # #符号
        "test$.com",  # $符号
        "test%.com",  # %符号
        "test^.com",  # ^符号
        "test&.com",  # &符号
        "test*.com",  # *符号
        "test(.com",  # (符号
        "test).com",  # )符号
        "test+.com",  # +符号
        "test=.com",  # =符号
        "test[.com",  # [符号
        "test].com",  # ]符号
        "test{.com",  # {符号
        "test}.com",  # }符号
        "test|.com",  # |符号
        "test\\.com",  # \符号
        "test/.com",  # /符号
        "test:.com",  # :符号
        "test;.com",  # ;符号
        "test'.com",  # '符号
        'test".com',  # "符号
        "test<.com",  # <符号
        "test>.com",  # >符号
        "test?.com",  # ?符号
        "test,.com",  # ,符号
        "test~.com",  # ~符号
        "test`.com",  # `符号
        "test_.com",  # 下划线
        "test!.com",  # !符号
        "test x.com",  # 空格
        "test\t.com",  # 制表符
        "test\n.com",  # 换行符
        "test\r.com",  # 回车符
        "test\x00.com",  # 空字符
        "test\x01.com",  # 控制字符
        "test\x1f.com",  # 控制字符
        "test\x7f.com",  # DEL字符
        "test\x80.com",  # 非ASCII字符
        "test\xff.com",  # 非ASCII字符
        "123",  # 纯数字TLD
        "test.123",  # 数字TLD
        "xn--invalid",  # 无效punycode
        "xn--",  # 不完整punycode
        "a" * 64 + ".com",  # 超长标签
        "test." + "a" * 64 + ".com",  # 超长标签
        "-test.com",  # 标签以连字符开始
        "test-.com",  # 标签以连字符结束
        "test.a",  # TLD太短
        "test.ab",  # TLD太短
        "test.12345",  # TLD全数字
        "test.123abc123",  # TLD全数字
        "test.xn--",  # 不完整punycode TLD
        "test.xn--invalid",  # 无效punycode TLD
        "test.xn--123",  # 数字punycode TLD
        "test.xn--ab",  # 太短punycode TLD
    ]
    
    passed = 0
    total = len(invalid_domains)
    
    for i, domain in enumerate(invalid_domains):
        print(f"\n{i+1}. 测试域名: '{domain}'")
        
        try:
            identifiers = [{"type": "dns", "value": domain}]
            order_data, order_url = create_order(private_key, account_url, identifiers)
            print(f"   ❌ 不应该成功：订单被创建")
        except Exception as e:
            print(f"   ✅ 正确拒绝：{str(e)[:100]}...")
            passed += 1
    
    print(f"\n📊 无效域名结果: {passed}/{total} 测试通过")
    return passed == total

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
    
    print(f"\n📊 特殊情况结果: {passed_tests}/{len(test_cases)} 测试通过")
    return passed_tests == len(test_cases)

def main():
    print("🌐 ACME域名边界测试套件")
    print("测试各种域名相关边界情况和验证逻辑")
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
    
    # 运行所有域名边界测试
    tests = [
        ("通配符域名场景", test_wildcard_domain_scenarios),
        ("下划线域名验证", test_underscore_domain_validation),
        ("无效域名边界", test_invalid_domain_boundaries),
        ("特殊域名情况", test_special_domain_cases),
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
    print("📊 域名边界测试总结")
    print(f"{'='*60}")
    
    for test_name, result in results:
        status = "✅" if result else "❌"
        print(f"{status} {test_name}")
    
    print(f"\n总计: {passed}/{total} 测试通过")
    
    if passed == total:
        print("🎉 所有域名边界测试通过！")
        print("✅ ACME服务域名验证逻辑完整")
        return 0
    else:
        print("⚠️  部分测试失败，需要修复域名验证逻辑")
        return 1

if __name__ == "__main__":
    exit(main())