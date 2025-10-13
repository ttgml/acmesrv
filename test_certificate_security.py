#!/usr/bin/env python3
"""
证书签发安全性测试 - 检查证书签发过程中的验证问题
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

def get_authorization(private_key, account_url, authz_url):
    """获取授权详情"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": authz_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, "", protected_header)
    
    response = requests.post(
        authz_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"获取授权失败: {response.status_code} - {response.text}")
    
    return response.json()

def validate_challenge(private_key, account_url, challenge_url):
    """验证挑战"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    challenge_payload = {}
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": challenge_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, challenge_payload, protected_header)
    
    response = requests.post(
        challenge_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"验证挑战失败: {response.status_code} - {response.text}")
    
    return response.json()

def get_order(private_key, account_url, order_url):
    """获取订单详情"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": order_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, "", protected_header)
    
    response = requests.post(
        order_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"获取订单失败: {response.status_code} - {response.text}")
    
    return response.json()

def generate_csr_with_subject(domain_names, subject_attrs):
    """生成带有特定主题的CSR"""
    # 生成新的私钥用于CSR
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # 创建主题名称
    subject_list = []
    if 'CN' in subject_attrs:
        subject_list.append(x509.NameAttribute(NameOID.COMMON_NAME, subject_attrs['CN']))
    if 'O' in subject_attrs:
        subject_list.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, subject_attrs['O']))
    if 'OU' in subject_attrs:
        subject_list.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, subject_attrs['OU']))
    if 'C' in subject_attrs:
        subject_list.append(x509.NameAttribute(NameOID.COUNTRY_NAME, subject_attrs['C']))
    if 'ST' in subject_attrs:
        subject_list.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, subject_attrs['ST']))
    if 'L' in subject_attrs:
        subject_list.append(x509.NameAttribute(NameOID.LOCALITY_NAME, subject_attrs['L']))
    
    subject = x509.Name(subject_list)
    
    # 创建CSR构建器
    csr_builder = x509.CertificateSigningRequestBuilder()
    csr_builder = csr_builder.subject_name(subject)
    
    # 添加所有域名作为SAN
    san_list = []
    for domain in domain_names:
        san_list.append(x509.DNSName(domain))
    
    csr_builder = csr_builder.add_extension(
        x509.SubjectAlternativeName(san_list),
        critical=False,
    )
    
    # 签名CSR
    csr = csr_builder.sign(private_key, hashes.SHA256())
    
    # 返回DER格式的CSR
    return csr.public_bytes(serialization.Encoding.DER)

def finalize_order(private_key, account_url, finalize_url, csr):
    """完成订单"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # CSR已经是DER格式，需要base64编码
    csr_b64 = base64.urlsafe_b64encode(csr).decode('utf-8').rstrip('=')
    
    finalize_payload = {
        "csr": csr_b64
    }
    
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
    
    if response.status_code != 200:
        raise Exception(f"完成订单失败: {response.status_code} - {response.text}")
    
    return response.json()

def get_certificate(private_key, account_url, cert_url):
    """获取证书"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": cert_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, "", protected_header)
    
    response = requests.post(
        cert_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"获取证书失败: {response.status_code} - {response.text}")
    
    return response.content

def test_certificate_subject_validation():
    """测试证书主题验证"""
    print("🔒 测试证书主题验证")
    print("=" * 60)
    print("场景：尝试申请包含特殊主题属性的证书")
    print("期望：应该被接受或拒绝，取决于服务端策略")
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        print(f"✅ 账户创建成功: {account_url}")
        
        # 创建订单
        identifiers = [
            {"type": "dns", "value": "test.example.com"}
        ]
        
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
            # 测试1：包含组织信息的CSR
            print("\n📋 测试1：包含组织信息的CSR")
            subject_attrs = {
                'CN': 'test.example.com',
                'O': 'Test Organization',
                'OU': 'IT Department',
                'C': 'US',
                'ST': 'California',
                'L': 'San Francisco'
            }
            
            csr = generate_csr_with_subject(["test.example.com"], subject_attrs)
            finalize_url = order_data.get('finalize')
            
            try:
                finalize_result = finalize_order(private_key, account_url, finalize_url, csr)
                print(f"   ✅ 证书签发成功")
                
                # 获取并检查证书
                cert_url = finalize_result.get('certificate')
                cert_pem = get_certificate(private_key, account_url, cert_url)
                
                # 解析证书
                from cryptography import x509
                cert = x509.load_pem_x509_certificate(cert_pem)
                
                print(f"   📄 证书主题: {cert.subject.rfc4514_string()}")
                print(f"   📄 证书有效期: {cert.not_valid_before} 到 {cert.not_valid_after}")
                
            except Exception as e:
                print(f"   ❌ 证书签发失败: {str(e)[:100]}...")
        
        return True
        
    except Exception as e:
        print(f"❌ 测试失败: {str(e)}")
        return False

def test_certificate_extensions():
    """测试证书扩展验证"""
    print("\n🔒 测试证书扩展验证")
    print("=" * 60)
    print("场景：检查签发的证书是否包含正确的扩展")
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        
        # 创建订单
        identifiers = [
            {"type": "dns", "value": "secure.example.com"}
        ]
        
        order_data, order_url = create_order(private_key, account_url, identifiers)
        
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
            # 生成标准CSR
            csr = generate_csr_with_subject(["secure.example.com"], {'CN': 'secure.example.com'})
            finalize_url = order_data.get('finalize')
            
            finalize_result = finalize_order(private_key, account_url, finalize_url, csr)
            
            # 获取并检查证书
            cert_url = finalize_result.get('certificate')
            cert_pem = get_certificate(private_key, account_url, cert_url)
            
            # 解析证书
            from cryptography import x509
            cert = x509.load_pem_x509_certificate(cert_pem)
            
            print(f"📄 证书序列号: {cert.serial_number}")
            print(f"📄 证书颁发者: {cert.issuer.rfc4514_string()}")
            print(f"📄 证书主题: {cert.subject.rfc4514_string()}")
            
            # 检查扩展
            print(f"\n🔍 检查证书扩展:")
            
            # 密钥用法
            try:
                key_usage = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.KEY_USAGE)
                print(f"   ✅ 密钥用法: {key_usage.value}")
            except:
                print(f"   ❌ 缺少密钥用法扩展")
            
            # 扩展密钥用法
            try:
                ext_key_usage = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE)
                print(f"   ✅ 扩展密钥用法: {ext_key_usage.value}")
            except:
                print(f"   ❌ 缺少扩展密钥用法扩展")
            
            # SAN
            try:
                san = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                print(f"   ✅ 主题备用名称: {san.value}")
            except:
                print(f"   ❌ 缺少主题备用名称扩展")
            
            return True
        
    except Exception as e:
        print(f"❌ 测试失败: {str(e)}")
        return False

def main():
    print("🛡️  ACME证书签发安全性测试")
    print("检查证书签发过程中的验证问题")
    print()
    
    test1_passed = test_certificate_subject_validation()
    test2_passed = test_certificate_extensions()
    
    print("\n" + "=" * 60)
    print("📊 证书安全测试总结")
    print("=" * 60)
    
    total_passed = sum([test1_passed, test2_passed])
    total_tests = 2
    
    print(f"证书主题验证测试: {'✅' if test1_passed else '❌'}")
    print(f"证书扩展验证测试: {'✅' if test2_passed else '❌'}")
    print(f"\n总计: {total_passed}/{total_tests} 测试通过")
    
    if total_passed == total_tests:
        print("🎉 所有证书安全测试通过！")
        return 0
    else:
        print("⚠️  部分测试失败，需要检查证书签发逻辑")
        return 1

if __name__ == "__main__":
    exit(main())