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

constexpr std::size_t kInputSize  = 4;                              // 输入图像尺寸
constexpr std::size_t kKernelSize = 3;                              // 卷积核尺寸
constexpr std::size_t kOutputSize = kInputSize - kKernelSize + 1;   // 卷积输出尺寸
constexpr std::size_t kBatchSize  = 16;                             // CKKS单密文槽数量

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

// 将3×3卷积核扁平化，填充至16槽明文向量
std::vector<double> FlattenKernel(const DoubleMatrix& kernel)
{
    std::vector<double> packed(kBatchSize, 0.0);
    std::size_t slot = 0;
    for (const auto& row : kernel) {
        for (double value : row) {
            packed[slot++] = value;
        }
    }
    return packed;
}

// 截取输入图像的3×3窗口，扁平化填充至16槽明文向量
std::vector<double> PackWindow(const DoubleMatrix& input, std::size_t outRow, std::size_t outCol)
{
    std::vector<double> packed(kBatchSize, 0.0);
    std::size_t slot = 0;
    for (std::size_t kernelRow = 0; kernelRow < kKernelSize; kernelRow++) {
        for (std::size_t kernelCol = 0; kernelCol < kKernelSize; kernelCol++) {
            packed[slot++] = input[outRow + kernelRow][outCol + kernelCol];
        }
    }
    return packed;
}

// 格式化打印二维浮点矩阵
void PrintMatrix(const DoubleMatrix& matrix, int precision)
{
    std::cout << std::fixed << std::setprecision(precision);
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
    // ================================ 数据定义  ======================================== 
    // 4×4输入数据
    const DoubleMatrix input = {
        {1,  2,  3,  4},
        {5,  6,  7,  8},
        {9, 10, 11, 12},
        {13, 14, 15, 16},
    };
        
    // 3×3均值卷积核
    const DoubleMatrix kernel = {
        {0.1, 0.2, 0.1},
        {0.2, 0.4, 0.2},
        {0.1, 0.2, 0.1},
    };

    // 计算明文卷积真值
    const DoubleMatrix expected = PlainConvolution(input, kernel);
         
    // ================================ 密文卷积  ======================================== 
    std::cout << "===================== 密文卷积 ======================\n";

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

    // 线性累加所需旋转偏移量，将乘积密文分别旋转1~8个槽位
    const std::vector<int32_t> rotationIndices = {1, 2, 3, 4, 5, 6, 7, 8};
        
    // 生成旋转求值密钥
    cryptoContext->EvalRotateKeyGen(keyPair.secretKey, rotationIndices);

    // 卷积核加密
    const Plaintext encodedKernel = cryptoContext->MakeCKKSPackedPlaintext(FlattenKernel(kernel));
    const Ciphertext<DCRTPoly> encryptedKernel = cryptoContext->Encrypt(keyPair.publicKey, encodedKernel);
        
    // 初始化密文卷积输出结果矩阵
    DoubleMatrix actual(kOutputSize, std::vector<double>(kOutputSize, 0.0));
    std::size_t rotationCount = 0;          // 统计程序总共执行的密文旋转次数

    // 逐窗口执行密文卷积 
    for (std::size_t outRow = 0; outRow < kOutputSize; outRow++) {
        for (std::size_t outCol = 0; outCol < kOutputSize; outCol++) {
            const Plaintext encodedWindow = cryptoContext->MakeCKKSPackedPlaintext(PackWindow(input, outRow, outCol));
            const Ciphertext<DCRTPoly> encryptedWindow = cryptoContext->Encrypt(keyPair.publicKey, encodedWindow);
            const Ciphertext<DCRTPoly> products = cryptoContext->EvalMult(encryptedWindow, encryptedKernel);

            Ciphertext<DCRTPoly> encryptedSum = products;
            for (int32_t shift : rotationIndices) {
                encryptedSum = cryptoContext->EvalAdd(encryptedSum, cryptoContext->EvalRotate(products, shift));
                rotationCount++;
            }

            Plaintext decrypted;
            cryptoContext->Decrypt(keyPair.secretKey, encryptedSum, &decrypted);
            decrypted->SetLength(kBatchSize);
            const std::vector<double> slots = decrypted->GetRealPackedValue();
            actual[outRow][outCol] = slots.at(0);
        }
    }
        
    // ================================ 结果误差校验 =========================================
    constexpr double kTolerance = 1e-4;                 // 误差容忍阈值
    bool passed = true;
    double maxAbsoluteError = 0.0;
    // 逐像素对比明文真值与密文解密结果，统计最大绝对误差
    for (std::size_t row = 0; row < kOutputSize; row++) {
        for (std::size_t col = 0; col < kOutputSize; col++) {
            const double error = std::abs(expected[row][col] - actual[row][col]);
            maxAbsoluteError = std::max(maxAbsoluteError, error);
            passed = passed && error <= kTolerance;
        }
    }

    // ================================= 输出打印 ============================================
    std::cout << "CKKS 环维度:" << cryptoContext->GetRingDimension() << '\n';
    std::cout << "批大小:" << kBatchSize << "\n";
    std::cout << "\n输入明文数据:\n";
    PrintMatrix(input, 6);
    std::cout << "\n卷积核:\n";
    PrintMatrix(kernel, 6);
    std::cout << "\n明文卷积结果:\n";
    PrintMatrix(expected, 6);
    std::cout << "\n密文卷积解密结果:\n";
    PrintMatrix(actual, 6);
    std::cout << "\n最大绝对误差:" << std::scientific << maxAbsoluteError << '\n';
    std::cout << "旋转次数:" << rotationCount << "(4 个窗口  x 每窗口 8 次)\n";
    std::cout << (passed ? "验证通过: 密文卷积结果正确。\n" : "验证失败: 误差超过阈值。\n");

    return passed ? 0 : 2;
}

