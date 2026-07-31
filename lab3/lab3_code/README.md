# 对称密码软件优化
## 一、项目简介
本项目围绕4种对称分组密码(AES-128 / SM4 / GIFT-64 / TWINE-80)开展软件性能优化,优化方法覆盖T-table、shuffle以及最新指令集优化,并基于优化后的底层密码实现CTR/GCM/XTS三种标准分组密码工作模式,并进行了性能测试。

## 二、目录树结构
原始文件
```
lab3_code/
├── crypto/
│ ├── aes/ 
│ │ ├── include/ 
│ │ │ └──aes.h
│ │ └── src/
│ │   ├── aes.c 
│ │   ├── aes_T.c 
│ │   └── aes_ni.c 
│ ├── common/ 
│ │ ├── crypto_common.h 
│ │ └── crypto_common.c 
│ ├── gift/ 
│ │ ├── include/ 
│ │ │ └──gift.h
│ │ └── src/
│ │   ├── gift.c 
│ │   ├── gift_shuffle.c
│ │   └── gift_T.c 
│ ├── sm4/ 
│ │ ├── include/ 
│ │ │ └──sm4.h
│ │ └── src/
│ │   ├── sm4.c 
│ │   ├── sm4_shuffle.c
│ │   └── sm4_T.c 
│ └── twine/ 
│   ├── include/ 
│   │ └──twine.h
│   └── src/
│     ├── twine.c 
│     ├── twine_shuffle.c
│     └── twine_T.c 
├── mode/ 
│ ├── crypto_mode.h
│ └── crypto_mode.c 
├── test/ 
│ ├── test_aes_vectors.c 
│ ├── test_aes_speed.c 
│ ├── test_gift_vectors.c
│ ├── test_gift_speed.c
│ ├── test_sm4_vectors.c
│ ├── test_sm4_speed.c
│ ├── test_twine_vectors.c
│ ├── test_twine_speed.c
│ └── test_mode_vectors.c 
├── Makefile 
└── README.md 
```
编译产物
```
lab3_code/
└── build/ 
  ├── test_aes_vectors 
  ├── test_aes_speed 
  ├── test_gift_vectors
  ├── test_gift_speed
  ├── test_sm4_vectors
  ├── test_sm4_speed
  ├── test_twine_vectors
  ├── test_twine_speed
  └── test_mode_vectors 
```

## 三、编译运行环境
1. 操作系统:Ubuntu 20.04/22.04
2. 编译器:GCC
3. CPU指令集依赖:SSE4.1、SSSE3、PCLMULQDQ、AES-NI

## 四、Makefile 使用指南
### 1. 编译所有测试程序
```bash
make all
```

### 2. 执行全部测试用例
```bash
make run
```

### 3. 清空编译生成文件
```bash
make clean
```

### 4. 单独执行指定测试程序
```bash
# 工作模式（CTR/XTS/GCM）正确性测试
./build/test_mode_vectors

# AES算法性能测速
./build/test_aes_speed
```
