# SM3 软件实现与 SIMD 优化项目说明

## 1. 项目目标

本项目实现 SM3 密码杂凑算法的基础版本和 SIMD 优化版本，覆盖两种处理器架构：

- x86-64：AVX2 和 AVX-512 指令集。
- ARM64：NEON 指令集。

每种架构都保留标量基础实现作为正确性基准。优化实现分为两类：

1. 单消息 SIMD/GPR 混合实现。
2. 多消息 SIMD 并行实现。

当前提供的实现如下：

| 实现 | SIMD 寄存器 | 并行消息数 | 主要用途 |
|---|---:|---:|---|
| 标量基础实现 | 无 | 1 | 正确性基准和兼容后端 |
| AVX2 单消息优化 | 256 bit | 1 | x86 单消息混合优化 |
| AVX-512 单消息优化 | 512 bit | 1 | x86 单消息混合优化 |
| AVX2 8 消息并行 | 256 bit | 8 | x86 批量消息吞吐率优化 |
| AVX-512 16 消息并行 | 512 bit | 16 | x86 批量消息吞吐率优化 |
| ARM64 NEON 单消息优化 | 128 bit | 1 | ARM64 单消息混合优化 |
| ARM64 NEON 4 消息并行 | 128 bit | 4 | ARM64 批量消息吞吐率优化 |

## 2. 项目整体架构树

```text
lab4/
├── include/
│   └── sm3.h                  对外接口、常量和上下文结构
├── src/
│   ├── sm3.c                  SM3 标量基础实现和公共辅助函数
│   ├── sm3_internal.h         内部函数声明
│   ├── sm3_dispatch.c         根据处理器能力自动选择实现
│   ├── sm3_avx2.c             AVX2 单消息和 8 消息并行实现
│   ├── sm3_avx512.c           AVX-512 单消息和 16 消息并行实现
│   └── sm3_neon.c             ARM64 NEON 单消息和 4 消息并行实现
├── test/
│   └── test_sm3.c             “abc”标准向量正确性测试
├── benchmark/
│   └── bench_sm3.c            单消息和多消息吞吐率测试
├── Makefile                   Ubuntu/GCC 构建及 ARM64 交叉编译
├── CMakeLists.txt             CMake 构建配置
├── build.ps1                 Windows PowerShell 构建脚本
└── README.md                  项目简要说明
```

编译后还会产生以下目录：

```text
build/                         当前处理器架构的程序
├── test_sm3
└── bench_sm3

build-arm64/                   交叉编译产生的 ARM64 程序
├── test_sm3
└── bench_sm3
```


## 3. 实验环境

### 3.1 Windows 主机

```text
操作系统：Windows 64 bit
处理器架构：x86-64
虚拟化软件：VMware
本地构建工具：GCC 和 PowerShell
```

Windows 构建主要用于快速检查源码能否编译，并运行 x86-64 正确性测试。

### 3.2 Ubuntu 虚拟机

```text
操作系统：Ubuntu 20.04 64 bit
虚拟机架构：x86-64
原生指令集：AVX2、AVX-512
构建工具：GCC、GNU Make
```

可使用以下命令记录报告中的具体环境：

```bash
uname -a
uname -m
lscpu | grep -E 'Model name|Architecture|Flags|Features'
gcc --version
make --version
```

### 3.3 ARM64 交叉编译环境

由于 Ubuntu 虚拟机本身是 x86-64，ARM64 程序使用以下工具：

```text
aarch64-linux-gnu-gcc：在 x86-64 中生成 ARM64 Linux 可执行文件
qemu-aarch64：在 x86-64 中模拟执行 ARM64 用户态程序
```

安装命令：

```bash
sudo apt update
sudo apt install gcc-aarch64-linux-gnu qemu-user
```

QEMU 只用于验证 ARM64 程序能够执行且摘要结果正确。QEMU 需要把 ARM64 指令
动态翻译为 x86-64 指令，所以 QEMU 测得的吞吐率不能代表真实 ARM64 和 NEON
性能。

## 4. 编译和运行方法


### 4.1 Ubuntu x86-64 原生构建

进入项目目录：

```bash
cd ~/Desktop/lab4
```

编译全部程序：

```bash
make
```

编译并运行正确性测试：

```bash
make test
```

编译并运行性能测试：

```bash
make bench
```

清理编译结果：

```bash
make clean
```


### 4.2 在 x86-64 Ubuntu 中交叉编译 ARM64

生成 ARM64 正确性测试和性能测试程序：

```bash
make arm64
```

通过 QEMU 运行 ARM64 正确性测试：

```bash
make arm64-test
```

通过 QEMU 检查性能测试程序能否运行：

```bash
make arm64-bench
```

生成的 ARM64 程序为：

```text
build-arm64/test_sm3
build-arm64/bench_sm3
```

### 4.3 在真实 ARM64 Linux 中运行

将完整项目复制到真实 ARM64 Linux 设备后，直接使用本机 GCC 编译：

```bash
make clean
make test
make bench
```

真实 ARM64 设备上的 `make bench` 结果才可以用于评价 NEON 优化效果。

## 5. 正确性测试

测试程序使用 SM3 标准消息：

```text
abc
```

标准摘要为：

```text
66c7f0f462eeedd9d1f2d46bdc10e4e2
4167c4875cf2f7a2297da02b8f4ba8e0
```

测试会将每种实现产生的完整 32-byte 摘要与该标准摘要比较。性能程序显示的
`9f` 是性能测试消息摘要的第一个字节，用于避免编译器删除计算并快速观察各
实现结果是否一致。它不是速度、正确率或完整 SM3 摘要。

## 6. 吞吐率计算

单消息实现的吞吐率为：

```text
吞吐率 = 单条消息长度 × 迭代次数 ÷ 运行时间
```

多消息实现显示的是所有并行消息的合计吞吐率：

```text
吞吐率 = 单条消息长度 × 并行消息数 × 迭代次数 ÷ 运行时间
```

当前性能程序中：

```text
单条消息长度：1 MiB
单消息迭代次数：32
多消息迭代次数：8
```

因此每项测试处理的数据总量为：

| 测试 | 总数据量 |
|---|---:|
| 单消息实现 | 1 MiB × 32 = 32 MiB |
| AVX2 8 消息并行 | 1 MiB × 8 × 8 = 64 MiB |
| AVX-512 16 消息并行 | 1 MiB × 16 × 8 = 128 MiB |
| ARM64 NEON 4 消息并行 | 1 MiB × 4 × 8 = 32 MiB |

多消息版本的结果表示批量处理能力，不能直接解释为单条消息延迟降低了 8 倍或
16 倍。
