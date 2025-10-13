#!/usr/bin/env python3
"""
全面安全测试 - 检查各种校验问题
包括域名合规性、CSR验证、CA证书签发等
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
    
    return response

def test_invalid_domain_names():
    """测试无效域名处理"""
    print("🔒 测试无效域名处理")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_response = create_account(private_key, n_b64, e_b64)
    
    # 获取账户URL
    account_url = account_response.headers.get('Location')
    if not account_url:
        account_url = account_response.json().get('id')
        if account_url and not account_url.startswith('http'):
            account_url = f"{DEFAULT_BASE_URL}/account/{account_url}"
    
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
        
        # 创建新订单
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        nonce = nonce_response.headers.get('Replay-Nonce')
        
        order_payload = {
            "identifiers": [{"type": "dns", "value": domain}]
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
        
        if response.status_code == 400:
            error_detail = response.json().get('detail', '')
            print(f"   ✅ 正确拒绝：{error_detail}")
            passed += 1
        else:
            print(f"   ❌ 不应该接受：HTTP {response.status_code}")
            if response.status_code == 201:
                print(f"   ⚠️  订单被创建，这是安全问题！")
    
    print(f"\n📊 结果: {passed}/{total} 测试通过")
    return passed == total

def test_csr_validation():
    """测试CSR验证"""
    print("\n🔐 测试CSR验证")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_response = create_account(private_key, n_b64, e_b64)
    
    # 获取账户URL
    account_url = account_response.headers.get('Location')
    if not account_url:
        account_url = account_response.json().get('id')
        if account_url and not account_url.startswith('http'):
            account_url = f"{DEFAULT_BASE_URL}/account/{account_url}"
    
    def complete_challenge_for_order(order_data, private_key, account_url):
        """完成订单的挑战验证"""
        # 获取挑战信息
        authzs = order_data.get('authorizations', [])
        if not authzs:
            return False
        
        for authz_url in authzs:
            # 获取授权详情
            nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
            nonce = nonce_response.headers.get('Replay-Nonce')
            
            protected_header = {
                "alg": "RS256",
                "kid": account_url,
                "url": authz_url,
                "nonce": nonce
            }
            
            jws = create_jws(private_key, {}, protected_header)
            
            authz_response = requests.post(
                authz_url,
                headers={'Content-Type': 'application/jose+json'},
                data=json.dumps(jws)
            )
            
            if authz_response.status_code != 200:
                continue
            
            authz_data = authz_response.json()
            challenges = authz_data.get('challenges', [])
            
            # 找到可用的挑战
            for challenge in challenges:
                challenge_url = challenge.get('url')
                if challenge_url:
                    # 模拟完成挑战（由于我们跳过了HTTP-01和DNS-01，这里直接标记为完成）
                    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
                    nonce = nonce_response.headers.get('Replay-Nonce')
                    
                    protected_header = {
                        "alg": "RS256",
                        "kid": account_url,
                        "url": challenge_url,
                        "nonce": nonce
                    }
                    
                    # 发送空负载表示完成挑战
                    jws = create_jws(private_key, {}, protected_header)
                    
                    challenge_response = requests.post(
                        challenge_url,
                        headers={'Content-Type': 'application/jose+json'},
                        data=json.dumps(jws)
                    )
                    
                    if challenge_response.status_code in [200, 202]:
                        print(f"   ✅ 挑战完成: {challenge.get('type')}")
                        return True
        
        return False
    
    # 测试1: 创建包含无效域名的CSR
    print("1. 测试包含无效域名的CSR")
    
    # 创建订单
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    order_payload = {
        "identifiers": [{"type": "dns", "value": "test.example.com"}]
    }
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": f"{DEFAULT_BASE_URL}/new-order",
        "nonce": nonce
    }
    
    jws = create_jws(private_key, order_payload, protected_header)
    
    order_response = requests.post(
        f"{DEFAULT_BASE_URL}/new-order",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if order_response.status_code != 201:
        print(f"❌ 订单创建失败: {order_response.status_code}")
        return False
    
    order_data = order_response.json()
    finalize_url = order_data.get('finalize')
    
    # 调试信息
    print(f"   订单响应: {json.dumps(order_data, indent=2)}")
    print(f"   finalize_url: {finalize_url}")
    
    if not finalize_url:
        print("   ❌ finalize_url 为 None，检查订单响应")
        return False
    
    # 完成挑战验证
    print("   完成挑战验证...")
    challenge_completed = complete_challenge_for_order(order_data, private_key, account_url)
    if not challenge_completed:
        print("   ⚠️  挑战验证未完成，继续测试...")
    
    # 重新获取订单状态
    order_id = order_data.get('id')
    if order_id:
        order_url = f"{DEFAULT_BASE_URL}/order/{order_id}"
        
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        nonce = nonce_response.headers.get('Replay-Nonce')
        
        protected_header = {
            "alg": "RS256",
            "kid": account_url,
            "url": order_url,
            "nonce": nonce
        }
        
        jws = create_jws(private_key, {}, protected_header)
        
        order_status_response = requests.post(
            order_url,
            headers={'Content-Type': 'application/jose+json'},
            data=json.dumps(jws)
        )
        
        if order_status_response.status_code == 200:
            order_data = order_status_response.json()
            print(f"   订单状态: {order_data.get('status')}")
    else:
        print("   ❌ 订单ID不存在")
    
    # 生成新的私钥用于CSR
    csr_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # 创建包含无效域名的CSR（测试1）
    print("   创建包含无效域名的CSR...")
    invalid_csr = x509.CertificateSigningRequestBuilder()
    invalid_csr = invalid_csr.subject_name(x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "invalid_domain.com"),
    ]))
    invalid_csr = invalid_csr.add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("test_.example.com"),  # 包含下划线
            x509.DNSName("test..example.com"),  # 连续点号
            x509.DNSName("test@example.com"),   # 包含@符号
        ]),
        critical=False,
    )
    invalid_csr = invalid_csr.sign(csr_private_key, hashes.SHA256())
    
    csr_der = invalid_csr.public_bytes(serialization.Encoding.DER)
    csr_b64 = base64.urlsafe_b64encode(csr_der).decode('utf-8').rstrip('=')
    
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    finalize_payload = {"csr": csr_b64}
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": finalize_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, finalize_payload, protected_header)
    
    # 检查finalize_url是否有效
    if not finalize_url:
        print("   ❌ finalize_url 为 None")
        return False
    
    print(f"   使用 finalize_url: {finalize_url}")
        
    try:
        response = requests.post(
            finalize_url,
            headers={'Content-Type': 'application/jose+json'},
            data=json.dumps(jws)
        )
        print(f"   finalize响应状态: {response.status_code}")
        if response.status_code != 200:
            print(f"   finalize响应内容: {response.text}")
    except Exception as e:
        print(f"   ❌ 请求失败: {e}")
        import traceback
        traceback.print_exc()
        return False
    
    if response.status_code == 400:
        print("   ✅ 正确拒绝包含无效域名的CSR")
        result1 = True
    else:
        print(f"   ❌ 应该拒绝包含无效域名的CSR，但得到: {response.status_code}")
        result1 = False
    
    # 测试2: 创建有效CSR
    print("2. 测试有效CSR")
    
    # 创建新订单
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    order_payload = {
        "identifiers": [{"type": "dns", "value": "test.example.com"}]
    }
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": f"{DEFAULT_BASE_URL}/new-order",
        "nonce": nonce
    }
    
    jws = create_jws(private_key, order_payload, protected_header)
    
    order_response = requests.post(
        f"{DEFAULT_BASE_URL}/new-order",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if order_response.status_code != 201:
        print(f"❌ 有效订单创建失败: {order_response.status_code}")
        return False
    
    order_data = order_response.json()
    finalize_url = order_data.get('finalize')
    
    # 完成挑战验证
    print("   完成挑战验证...")
    challenge_completed = complete_challenge_for_order(order_data, private_key, account_url)
    if not challenge_completed:
        print("   ⚠️  挑战验证未完成，继续测试...")
    
    # 重新获取订单状态
    order_id = order_data.get('id')
    if order_id:
        order_url = f"{DEFAULT_BASE_URL}/order/{order_id}"
        
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        nonce = nonce_response.headers.get('Replay-Nonce')
        
        protected_header = {
            "alg": "RS256",
            "kid": account_url,
            "url": order_url,
            "nonce": nonce
        }
        
        jws = create_jws(private_key, {}, protected_header)
        
        order_status_response = requests.post(
            order_url,
            headers={'Content-Type': 'application/jose+json'},
            data=json.dumps(jws)
        )
        
        if order_status_response.status_code == 200:
            order_data = order_status_response.json()
            print(f"   订单状态: {order_data.get('status')}")
    else:
        print("   ❌ 订单ID不存在")
    
    valid_csr = x509.CertificateSigningRequestBuilder()
    valid_csr = valid_csr.subject_name(x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
    ]))
    valid_csr = valid_csr.add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("test.example.com"),
        ]),
        critical=False,
    )
    # 为有效CSR生成新的私钥
    valid_csr_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    valid_csr = valid_csr.sign(valid_csr_private_key, hashes.SHA256())
    
    csr_der = valid_csr.public_bytes(serialization.Encoding.DER)
    csr_b64 = base64.urlsafe_b64encode(csr_der).decode('utf-8').rstrip('=')
    
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    finalize_payload = {"csr": csr_b64}
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": finalize_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, finalize_payload, protected_header)
    
    response = requests.post(
        finalize_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code == 200:
        print("   ✅ 正确接受有效CSR")
        result2 = True
    else:
        print(f"   ❌ 应该接受有效CSR，但得到: {response.status_code} - {response.text}")
        result2 = False
    
    return result1 and result2

def test_certificate_issuance_security():
    """测试证书签发安全性"""
    print("\n🛡️  测试证书签发安全性")
    print("=" * 50)
    
    private_key, n_b64, e_b64 = generate_keypair()
    account_response = create_account(private_key, n_b64, e_b64)
    
    # 获取账户URL
    account_url = account_response.headers.get('Location')
    if not account_url:
        account_url = account_response.json().get('id')
        if account_url and not account_url.startswith('http'):
            account_url = f"{DEFAULT_BASE_URL}/account/{account_url}"
    
    # 测试1: 验证订单过期时间
    print("1. 验证订单过期时间设置")
    
    # 创建订单
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    order_payload = {
        "identifiers": [{"type": "dns", "value": "valid.example.com"}]
    }
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": f"{DEFAULT_BASE_URL}/new-order",
        "nonce": nonce
    }
    
    jws = create_jws(private_key, order_payload, protected_header)
    
    order_response = requests.post(
        f"{DEFAULT_BASE_URL}/new-order",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if order_response.status_code != 201:
        print(f"❌ 订单创建失败: {order_response.status_code}")
        return False
    
    order_data = order_response.json()
    
    # 检查订单过期时间（不是证书有效期）
    expires = order_data.get('expires')
    if expires:
        from datetime import datetime
        try:
            expire_time = datetime.fromisoformat(expires.replace('Z', '+00:00'))
            now = datetime.now(expire_time.tzinfo)
            days_until_expire = (expire_time - now).days
            
            if 1 <= days_until_expire <= 30:  # 合理的订单过期时间范围（1-30天）
                print(f"   ✅ 订单过期时间合理: {days_until_expire}天")
                result1 = True
            else:
                print(f"   ❌ 订单过期时间异常: {days_until_expire}天")
                result1 = False
        except Exception as e:
            print(f"   ❌ 解析订单过期时间失败: {e}")
            result1 = False
    else:
        print("   ⚠️  未找到订单过期时间信息")
        result1 = True  # 不强制要求
    
    return result1

def main():
    """主测试函数"""
    print("🚀 全面安全测试")
    print("=" * 60)
    print("测试ACME服务端的各种安全校验机制")
    print("=" * 60)
    
    # 测试服务连接
    try:
        response = requests.get(f"{DEFAULT_BASE_URL}/directory", timeout=5)
        if response.status_code != 200:
            print(f"❌ 服务连接失败: {response.status_code}")
            return
        print("✅ 服务连接正常")
    except Exception as e:
        print(f"❌ 服务连接失败: {e}")
        return
    
    tests = [
        ("无效域名处理", test_invalid_domain_names),
        ("CSR验证", test_csr_validation),
        ("证书签发安全性", test_certificate_issuance_security),
    ]
    
    results = []
    
    for test_name, test_func in tests:
        try:
            print(f"\n{'='*60}")
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"❌ {test_name} 测试异常: {e}")
            results.append((test_name, False))
    
    # 总结
    print(f"\n{'='*60}")
    print("📊 安全测试总结")
    print("=" * 60)
    
    passed = 0
    for test_name, result in results:
        status = "✅ 通过" if result else "❌ 失败"
        print(f"{test_name}: {status}")
        if result:
            passed += 1
    
    print(f"\n总计: {passed}/{len(results)} 测试通过")
    
    if passed == len(results):
        print("🎉 所有安全测试通过！")
    else:
        print("⚠️  部分测试失败，存在安全风险")

if __name__ == "__main__":
    main()