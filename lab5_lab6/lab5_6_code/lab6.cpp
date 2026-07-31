#include <openfhe.h>
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <vector>

using namespace lbcrypto;

namespace {

// 自定义二维浮点矩阵，用于存储输入图像、卷积核、输出结果
using DoubleMatrix = std::vector<std::vector<double>>;

constexpr std::size_t kInputSize      = 4;                              // 输入图像尺寸
constexpr std::size_t kKernelSize     = 3;                              // 卷积核尺寸
constexpr std::size_t kOutputSize     = kInputSize - kKernelSize + 1;   // 卷积输出尺寸
constexpr std::size_t kOutputElements = kOutputSize * kOutputSize;      // 卷积输出总元素数量
constexpr std::size_t kKernelElements = kKernelSize * kKernelSize;      // 单个卷积核总权重数量
constexpr std::size_t kBlockSize = 16;                                  // 单窗口分组槽位数
constexpr std::size_t kBatchSize = kOutputElements * kBlockSize;        // 总批处理槽数

// 明文标准卷积计算
DoubleMatrix PlainConvolution(const DoubleMatrix& input, const DoubleMatrix& kernel)
{
    DoubleMatrix result(kOutputSize, std::vector<double>(kOutputSize, 0.0));
    for (std::size_t outRow = 0; outRow < kOutputSize; outRow++) {
        for (std::size_t outCol = 0; outCol < kOutputSize; outCol++) {
            for (std::size_t kernelRow = 0; kernelRow < kKernelSize; kernelRow++) {
                for (std::size_t kernelCol = 0; kernelCol < kKernelSize; kernelCol++) {
                    result[outRow][outCol] +=
                        input[outRow + kernelRow][outCol + kernelCol] *
                        kernel[kernelRow][kernelCol];
                }
            }
        }
    }
    return result;
}

// 向上取整log2，计算树型累加所需最小旋转层数
std::size_t CeilLog2(std::size_t value)
{
    std::size_t result = 0;
    std::size_t capacity = 1;
    while (capacity < value) {
        capacity <<= 1U;
        result++;
    }
    return result;
}

// 批量打包全部4个卷积窗口，合并至同一条64槽明文向量
void PackAllWindows(const DoubleMatrix& input, const DoubleMatrix& kernel, std::vector<double>& packedInput, std::vector<double>& packedKernel)
{
    packedInput.assign(kBatchSize, 0.0);
    packedKernel.assign(kBatchSize, 0.0);

    std::size_t outputIndex = 0;
    for (std::size_t outRow = 0; outRow < kOutputSize; outRow++) {
        for (std::size_t outCol = 0; outCol < kOutputSize; outCol++) {
            const std::size_t blockStart = outputIndex * kBlockSize;
            std::size_t elementIndex = 0;

            for (std::size_t kernelRow = 0; kernelRow < kKernelSize; kernelRow++) {
                for (std::size_t kernelCol = 0; kernelCol < kKernelSize; kernelCol++) {
                    const std::size_t slot = blockStart + elementIndex;
                    packedInput[slot] =
                        input[outRow + kernelRow][outCol + kernelCol];
                    packedKernel[slot] = kernel[kernelRow][kernelCol];
                    elementIndex++;
                }
            }
            outputIndex++;
        }
    }
}

// 格式化打印二维浮点矩阵
void PrintMatrix(const DoubleMatrix& matrix)
{
    std::cout << std::fixed << std::setprecision(6);
    for (const auto& row : matrix) {
        for (double value : row) {
            std::cout << std::setw(12) << value;
        }
        std::cout << '\n';
    }
}
}  // namespace

int main()
{
    std::cout << "======= 采用'打包 → 旋转 → 累加'策略最小旋转次数分析 =======\n";

    // ================================ 数据定义  ======================================== 
    // 4×4原始输入像素矩阵
    const DoubleMatrix input = {
        {1,  2,  3,  4},
        {5,  6,  7,  8},
        {9, 10, 11, 12},
        {13, 14, 15, 16},
    };
        
    // 3×3均值平滑卷积核
    const DoubleMatrix kernel = {
        {0.1, 0.2, 0.1},
        {0.2, 0.4, 0.2},
        {0.1, 0.2, 0.1},
    };
        
    // 计算明文卷积真值
    const DoubleMatrix expected = PlainConvolution(input, kernel);

    // 批量打包全部4个卷积窗口
    std::vector<double> packedInput;
    std::vector<double> packedKernel;
    PackAllWindows(input, kernel, packedInput, packedKernel);
        
    // CKKS同态加密环境初始化 
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetMultiplicativeDepth(1);
    parameters.SetScalingModSize(50);
    parameters.SetBatchSize(kBatchSize);
    parameters.SetSecurityLevel(HEStd_128_classic);
        
    // 根据配置生成CKKS加密上下文
    const CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);
    cryptoContext->Enable(PKE);
    cryptoContext->Enable(KEYSWITCH);
    cryptoContext->Enable(LEVELEDSHE);
        
    // 生成公私密钥对
    const KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();
    if (!keyPair.good()) {
        std::cerr << "错误：密钥生成失败。\n";
        return 1;
    }
        
    // 生成乘法求值密钥，支持密文-密文乘法运算
    cryptoContext->EvalMultKeyGen(keyPair.secretKey);

    // 二进制树型累加所需旋转偏移量：1、2、4、8
    const std::vector<int32_t> rotationIndices = {1, 2, 4, 8};
        
    // 生成旋转求值密钥
    cryptoContext->EvalRotateKeyGen(keyPair.secretKey, rotationIndices);

    // 明文编码、公钥加密
    const Plaintext encodedInput = cryptoContext->MakeCKKSPackedPlaintext(packedInput);
    const Plaintext encodedKernel = cryptoContext->MakeCKKSPackedPlaintext(packedKernel);
    const Ciphertext<DCRTPoly> encryptedInput = cryptoContext->Encrypt(keyPair.publicKey, encodedInput);
    const Ciphertext<DCRTPoly> encryptedKernel = cryptoContext->Encrypt(keyPair.publicKey, encodedKernel);

    // 密文SIMD乘法，批量计算4窗口逐槽乘积
    Ciphertext<DCRTPoly> encryptedSums = cryptoContext->EvalMult(encryptedInput, encryptedKernel);
         
    // 二进制树型累加，并行完成4窗口求和
    std::size_t actualRotationCount = 0;
    for (int32_t shift : rotationIndices) {
        // 每一步都把当前部分和的覆盖范围扩大一倍： 1 -> 2 -> 4 -> 8 -> 16 个槽
        encryptedSums = cryptoContext->EvalAdd(encryptedSums, cryptoContext->EvalRotate(encryptedSums, shift));
        actualRotationCount++;
    }

    // 密文解密，提取各窗口卷积结果
    Plaintext decrypted;
    cryptoContext->Decrypt(keyPair.secretKey, encryptedSums, &decrypted);
    decrypted->SetLength(kBatchSize);
    const std::vector<double> slots = decrypted->GetRealPackedValue();

    DoubleMatrix actual(kOutputSize, std::vector<double>(kOutputSize, 0.0));
    for (std::size_t outputIndex = 0; outputIndex < kOutputElements; outputIndex++) {
        const std::size_t row = outputIndex / kOutputSize;
        const std::size_t col = outputIndex % kOutputSize;
        actual[row][col] = slots.at(outputIndex * kBlockSize);
    }

    // 密文结果与明文真值误差校验
    constexpr double kTolerance = 1e-4;
    bool passed = true;
    double maxAbsoluteError = 0.0;
    for (std::size_t row = 0; row < kOutputSize; row++) {
        for (std::size_t col = 0; col < kOutputSize; col++) {
            const double error = std::abs(expected[row][col] - actual[row][col]);
            maxAbsoluteError = std::max(maxAbsoluteError, error);
            passed = passed && error <= kTolerance;
        }
    }

    // 旋转次数理论值与实际值对比计算
    const std::size_t theoreticalMinimum = CeilLog2(kKernelElements);
    const std::size_t linearPerWindow = (kKernelElements - 1) * kOutputElements;
    const std::size_t treePerWindow = theoreticalMinimum * kOutputElements;
    const bool reachedMinimum = actualRotationCount == theoreticalMinimum;
        
    // 输出打印
    std::cout << "\n打包布局:4 个分组  x 16 槽 = " << kBatchSize << " 槽\n";
    std::cout << "每组布局: [9 个有效乘积, 7 个零]\n\n";
    std::cout << "明文卷积结果:\n";
    PrintMatrix(expected);
    std::cout << "\n密文卷积解密结果:\n";
    PrintMatrix(actual);
    std::cout << "\n最大绝对误差:" << std::scientific << maxAbsoluteError << '\n';

    std::cout << "\n--------------------- 旋转次数分析 -------------------------\n";
    std::cout << "逐窗口线性累加:" << linearPerWindow << " 次(4 x 8)\n";
    std::cout << "逐窗口树式累加:" << treePerWindow << " 次(4 x 4)\n";
    std::cout << "本实现 SIMD 分组树式累加:" << actualRotationCount << " 次\n";
    std::cout << "理论下界 ceil(log2(9)):" << theoreticalMinimum << " 次\n";
    std::cout << (reachedMinimum ? "结论: 本实现达到该打包/旋转/累加模型的理论最小旋转次数。\n" : "结论: 本实现尚未达到理论最小旋转次数。\n");
    std::cout << (passed ? "数值验证通过。\n" : "数值验证失败。\n");

    return passed && reachedMinimum ? 0 : 2;
}

