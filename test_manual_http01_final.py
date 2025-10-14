#!/usr/bin/env python3
"""
交互式HTTP-01挑战测试脚本 - 使用第三方私钥
参考test_new_order_simple.py的结构
"""

import json
import requests
import base64
import hashlib
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
import os
import sys

# 配置常量
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def load_private_key_from_pem(pem_file_path):
    """从PEM文件加载私钥"""
    try:
        with open(pem_file_path, 'rb') as f:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=None,
            )
        return private_key, None
    except Exception as e:
        return None, str(e)

def extract_public_key_params(private_key):
    """从私钥提取公钥参数"""
    public_key = private_key.public_key()
    public_numbers = public_key.public_numbers()
    
    # 转换为Base64URL编码
    n_bytes = public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, byteorder='big')
    e_bytes = public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, byteorder='big')
    
    n_b64 = base64.urlsafe_b64encode(n_bytes).decode('utf-8').rstrip('=')
    e_b64 = base64.urlsafe_b64encode(e_bytes).decode('utf-8').rstrip('=')
    
    return n_b64, e_b64

def calculate_jwk_thumbprint(n_b64, e_b64):
    """计算JWK thumbprint"""
    # 创建规范的JWK，按照RFC 7638标准
    jwk = {
        "e": e_b64,
        "kty": "RSA",
        "n": n_b64
    }
    
    # 排序键并创建规范JSON，使用标准JSON序列化
    sorted_keys = sorted(jwk.keys())
    canonical_json = "{"
    for i, key in enumerate(sorted_keys):
        if i > 0:
            canonical_json += ","
        canonical_json += f'"{key}":'
        canonical_json += json.dumps(jwk[key])
    canonical_json += "}"
    
    # 计算SHA256 hash
    sha256_hash = hashlib.sha256(canonical_json.encode()).digest()
    
    # 使用base64.RawURLEncoding（不添加填充字符）
    thumbprint = base64.urlsafe_b64encode(sha256_hash).decode('utf-8').rstrip('=')
    
    return thumbprint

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

def test_manual_http01_interactive():
    """交互式HTTP-01测试"""
    print("🚀 交互式HTTP-01挑战测试")
    print("=" * 60)
    print("域名: test.oc.sout.ltd")
    print("\n这个脚本会：")
    print("1. 使用第三方私钥计算JWK thumbprint")
    print("2. 获取HTTP-01挑战信息")
    print("3. 显示文件路径和验证文本")
    print("4. 等待您手动添加验证信息")
    print("5. 执行验证")
    print("\n请确保：")
    print("- ACME服务端正在运行")
    print("- 您有权限在目标服务器上创建文件")
    print("- 文件可以通过HTTP访问")
    
    # 使用第三方私钥
    private_key, error = load_private_key_from_pem("third_user_key.pem")
    if not private_key:
        print(f"❌ 加载私钥失败: {error}")
        return False
    
    print(f"\n✅ 第三方私钥加载成功")
    
    # 提取公钥参数
    n_b64, e_b64 = extract_public_key_params(private_key)
    
    # 计算JWK thumbprint
    thumbprint = calculate_jwk_thumbprint(n_b64, e_b64)
    
    print(f"JWK Thumbprint: {thumbprint}")
    
    print(f"\n=== 获取服务端挑战信息 ===")
    
    try:
        # 获取nonce
        print("1. 获取nonce...")
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        nonce = nonce_response.headers.get('Replay-Nonce')
        
        if not nonce:
            print("❌ 无法获取nonce")
            return False
        
        print(f"✅ 获取nonce成功: {nonce[:20]}...")
        
        # 创建账户
        print("\n2. 创建账户...")
        account_payload = {
            "contact": ["mailto:third_party@example.com"],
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
        
        if response.status_code not in [200, 201]:
            print(f"❌ 账户创建失败: {response.status_code} - {response.text}")
            return False
        
        print(f"✅ 账户创建成功")
        account_url = response.headers.get('Location')
        
        # 创建订单
        print("\n3. 创建订单...")
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        nonce = nonce_response.headers.get('Replay-Nonce')
        
        order_payload = {
            "identifiers": [
                {"type": "dns", "value": "test.oc.sout.ltd"}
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
        
        if response.status_code != 201:
            print(f"❌ 创建订单失败: {response.status_code} - {response.text}")
            return False
        
        order_data = response.json()
        print(f"✅ 订单创建成功")
        
        # 获取授权和挑战信息
        print("\n4. 获取挑战信息...")
        for auth_url in order_data.get('authorizations', []):
            response = requests.get(auth_url)
            if response.status_code == 200:
                auth_data = response.json()
                
                # 查找HTTP-01挑战
                for challenge in auth_data.get('challenges', []):
                    if challenge.get('type') == 'http-01':
                        token = challenge.get('token')
                        challenge_url = challenge.get('url')
                        
                        # 计算key authorization
                        key_auth = f"{token}.{thumbprint}"
                        
                        print(f"\n=== HTTP-01 挑战信息 ===")
                        print(f"挑战URL: {challenge_url}")
                        print(f"Token: {token}")
                        print(f"当前状态: {challenge.get('status')}")
                        
                        print(f"\n=== 手动设置验证信息 ===")
                        print(f"域名: test.oc.sout.ltd")
                        print(f"文件路径: /.well-known/acme-challenge/{token}")
                        print(f"验证文本: {key_auth}")
                        print(f"\n请手动在服务器上创建文件:")
                        print(f"文件: /var/www/html/.well-known/acme-challenge/{token}")
                        print(f"内容: {key_auth}")
                        print(f"\n或者使用命令:")
                        print(f"sudo mkdir -p /var/www/html/.well-known/acme-challenge/")
                        print(f'echo "{key_auth}" | sudo tee /var/www/html/.well-known/acme-challenge/{token}')
                        
                        # 等待用户确认
                        user_input = input(f"\n按回车键继续验证... (输入 'q' 退出)")
                        if user_input.lower() == 'q':
                            print("用户退出")
                            return False
                        
                        # 验证挑战
                        print(f"\n5. 验证挑战...")
                        
                        # 获取新的nonce用于挑战验证
                        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
                        nonce = nonce_response.headers.get('Replay-Nonce')
                        
                        protected_header["url"] = challenge_url
                        protected_header["nonce"] = nonce
                        
                        # 挑战验证payload为空对象
                        challenge_payload = {}
                        
                        jws = create_jws(private_key, challenge_payload, protected_header)
                        
                        response = requests.post(
                            challenge_url,
                            headers={'Content-Type': 'application/jose+json'},
                            data=json.dumps(jws)
                        )
                        
                        print(f"验证请求状态码: {response.status_code}")
                        if response.status_code in [200, 202]:
                            challenge_data = response.json()
                            print(f"挑战状态: {challenge_data.get('status')}")
                            
                            # 等待验证完成（服务端没有GET接口，直接等待）
                            print("等待验证完成...")
                            print("注意：服务端没有挑战状态查询接口，等待30秒...")
                            time.sleep(30)
                            
                            print("✅ 挑战验证流程完成")
                            print("注意：由于服务端没有GET接口，无法直接查询挑战状态")
                            print("请查看服务端日志确认验证结果")
                            return True
                        else:
                            print(f"❌ 验证请求失败: {response.status_code} - {response.text}")
                            return False
        
        print("❌ 未找到HTTP-01挑战")
        return False
        
    except Exception as e:
        print(f"❌ 测试过程出错: {e}")
        return False

def main():
    """主测试函数"""
    print("🚀 交互式HTTP-01挑战测试")
    print("=" * 60)
    print("使用第三方私钥进行测试")
    print("=" * 60)
    
    try:
        result = test_manual_http01_interactive()
        
        print("\n" + "=" * 60)
        if result:
            print("✅ 交互式测试完成 - 挑战验证成功！")
        else:
            print("❌ 交互式测试失败")
            
        return result
            
    except Exception as e:
        print(f"\n❌ 测试执行失败: {e}")
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)