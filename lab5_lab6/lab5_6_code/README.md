# 全同态密码与应用
## 一 、项目简介
本项目基于开源全同态加密库 OpenFHE-CKKS 完成任务:
    lab5: 使用4×4输入图像、3×3卷积核(步长1、无填充)，基于CKKS打包编码实现密文卷积，解密后与明文卷积真值对比，验证计算正确性。
    lab6: 采用打包→旋转→累加经典向量内积实现策略，统计卷积窗口内积所需旋转移位次数，对比理论最小旋转次数，分析实现方案优化空间。

## 二、目录树结构
原始文件
```
lab5_6_code/
├── lab5.cpp
├── lab6.cpp
├── Makefile.lab5
├── Makefile.lab6
├── Makefile.ld_openfhe 
└── README.md
```
编译产物
```
lab5_6_code/
├── openfhe-development
├── lab5
└── lab6
```

## 三、编译运行环境
1. 操作系统: Ubuntu 20.04/22.0
2. 编译器: g++(GCC) 9.0+，支持 C++17 标准
3. 依赖库: OpenFHE-CKKS 全同态加密库
4. 硬件: CPU

## 四、Makefile 使用指南
### 1. OpenFHE 库下载与编译装配
```bash
make -f Makefile.ld_openfhe
```

### 2. 密文卷积程序编译 & 运行
```bash
# 编译lab5代码
make -f Makefile.lab5

# 执行密文卷积程序
./lab5
```

### 3. 旋转次数统计拓展程序编译 & 运行
```bash
# 编译lab6代码
make -f Makefile.lab6

执行旋转次数理论分析程序
./lab6
```

### 4. 清空编译产物
```bash
make clean -f Makefile.lab5
make clean -f Makefile.lab6
```

