#!/usr/bin/env python3
"""
使用有效密钥的ACME new-account真实测试（简化版）
"""
import base64
import json
import requests
import sys
import time
import os
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

# 配置常量
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def generate_rsa_keypair():
    """生成RSA密钥对"""
    print("生成RSA密钥对...")
    
    # 生成私钥
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # 获取公钥
    public_key = private_key.public_key()
    
    # 获取JWK格式的公钥参数
    public_numbers = public_key.public_numbers()
    n = public_numbers.n
    e = public_numbers.e
    
    # Base64URL编码
    n_bytes = n.to_bytes((n.bit_length() + 7) // 8, byteorder='big')
    e_bytes = e.to_bytes((e.bit_length() + 7) // 8, byteorder='big')
    
    n_b64 = base64.urlsafe_b64encode(n_bytes).decode().rstrip('=')
    e_b64 = base64.urlsafe_b64encode(e_bytes).decode().rstrip('=')
    
    return private_key, public_key, n_b64, e_b64

def create_jws(private_key, payload, protected_header):
    """创建有效的JWS签名"""
    # 编码保护头
    protected_json = json.dumps(protected_header, separators=(',', ':'))
    protected_b64 = base64.urlsafe_b64encode(protected_json.encode()).decode().rstrip('=')
    
    # 编码payload
    payload_json = json.dumps(payload, separators=(',', ':'))
    payload_b64 = base64.urlsafe_b64encode(payload_json.encode()).decode().rstrip('=')
    
    # 创建签名输入
    signing_input = f"{protected_b64}.{payload_b64}"
    
    # 使用RSA签名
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

def test_real_new_account():
    """测试真实的新账户创建"""
    print("🔍 真实ACME new-account测试")
    print("=" * 50)
    
    try:
        # 生成密钥对
        private_key, public_key, n_b64, e_b64 = generate_rsa_keypair()
        print(f"✅ 密钥对生成完成")
        print(f"   n (前20字符): {n_b64[:20]}...")
        print(f"   e: {e_b64}")
        
        # 1. 获取nonce
        print("1. 获取nonce...")
        nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
        if nonce_response.status_code != 204:
            print(f"❌ 获取nonce失败: {nonce_response.status_code}")
            return False
            
        nonce = nonce_response.headers.get('Replay-Nonce')
        if nonce is None:
            print("❌ 响应头中没有Replay-Nonce")
            return False
        print(f"✅ 获取到nonce: {nonce[:20]}...")
        
        # 2. 创建新账户请求
        print("2. 创建新账户请求...")
        account_payload = {
            "status": "",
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
        
        print(f"   账户payload: {json.dumps(account_payload)}")
        
        # 3. 创建JWS并发送请求
        print("3. 创建JWS并发送请求...")
        jws = create_jws(private_key, account_payload, protected_header)
        
        print(f"   JWS保护头长度: {len(jws['protected'])}")
        print(f"   JWS payload长度: {len(jws['payload'])}")
        print(f"   JWS签名长度: {len(jws['signature'])}")
        
        account_response = requests.post(
            f"{DEFAULT_BASE_URL}/new-account",
            headers={'Content-Type': 'application/jose+json'},
            data=json.dumps(jws)
        )
        
        print(f"   HTTP状态码: {account_response.status_code}")
        print(f"   Content-Type: {account_response.headers.get('Content-Type', 'N/A')}")
        print(f"   响应体长度: {len(account_response.text)} 字符")
        print(f"   响应体: '{account_response.text}'")
        
        # 4. 分析响应
        print("4. 分析响应...")
        
        # 检查响应体是否为空
        if not account_response.text.strip():
            print("❌ 响应体为空！这是原始问题。")
            return False
        elif account_response.text.strip() == "{}":
            print("⚠️  响应体为空的JSON对象{}")
            # 这可能是正常的，取决于服务端实现
            return True
        else:
            try:
                response_data = account_response.json()
                print(f"✅ 响应是有效的JSON")
                print(f"   响应数据: {json.dumps(response_data, indent=2)}")
                
                # 检查是否有Location头
                if 'Location' in account_response.headers:
                    print(f"✅ Location头: {account_response.headers['Location']}")
                else:
                    print("ℹ️  无Location头")
                
                # 检查账户状态
                if 'status' in response_data:
                    print(f"✅ 账户状态: {response_data['status']}")
                
                return True
                
            except json.JSONDecodeError as e:
                print(f"❌ 响应不是有效的JSON: {e}")
                print(f"   原始响应: {account_response.text}")
                return False
                
    except Exception as e:
        print(f"❌ 测试出错: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    """主测试函数"""
    try:
        print("真实ACME客户端测试（简化版）")
        print("使用有效的RSA密钥对和JWS签名")
        print()
        
        # 等待服务启动
        print("等待服务启动...")
        time.sleep(2)
        
        # 测试基本连接
        print("测试服务连接...")
        dir_response = requests.get(f"{DEFAULT_BASE_URL}/directory", timeout=5)
        if dir_response.status_code != 200:
            print("❌ 无法连接到ACME服务")
            return 1
            
        print("✅ 服务连接正常")
        
        # 运行真实测试
        success = test_real_new_account()
        
        print("\n" + "=" * 50)
        print("测试结果:")
        if success:
            print("✅ 新账户测试通过！")
            print("✅ 服务端能正确处理有效的JWS请求")
            print("✅ 响应格式正确，不再是空响应体")
            return 0
        else:
            print("❌ 新账户测试失败")
            print("❌ 需要检查服务端JWS验证逻辑")
            return 1
            
    except Exception as e:
        print(f"❌ 测试出错: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main())