#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <cstring>
#include <openssl/aes.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

// Константы для шифрования
const int KEY_SIZE = 32;        // AES-256
const int IV_SIZE = 16;         // Размер вектора инициализации
const int SALT_SIZE = 16;       // Размер соли
const int ITERATIONS = 100000;  // Количество итераций PBKDF2

// Структура заголовка зашифрованного файла
struct FileHeader {
    unsigned char salt[SALT_SIZE];
    unsigned char iv[IV_SIZE];
};

// Генерация ключа из пароля с использованием PBKDF2
bool deriveKey(const std::string& password, const unsigned char* salt, unsigned char* key) {
    if (PKCS5_PBKDF2_HMAC(password.c_str(), password.length(),
                          salt, SALT_SIZE,
                          ITERATIONS,
                          EVP_sha256(),
                          KEY_SIZE, key) != 1) {
        return false;
    }
    return true;
}

// Шифрование файла
bool encryptFile(const std::string& inputFile, const std::string& outputFile, const std::string& password) {
    // Открываем входной файл
    std::ifstream inFile(inputFile, std::ios::binary);
    if (!inFile) {
        std::cerr << "Ошибка: не удалось открыть файл " << inputFile << std::endl;
        return false;
    }

    // Создаем заголовок с солью и вектором инициализации
    FileHeader header;
    if (RAND_bytes(header.salt, SALT_SIZE) != 1 ||
        RAND_bytes(header.iv, IV_SIZE) != 1) {
        std::cerr << "Ошибка: не удалось сгенерировать случайные данные" << std::endl;
        return false;
    }

    // Генерируем ключ из пароля
    unsigned char key[KEY_SIZE];
    if (!deriveKey(password, header.salt, key)) {
        std::cerr << "Ошибка: не удалось сгенерировать ключ" << std::endl;
        return false;
    }

    // Читаем содержимое файла
    std::vector<unsigned char> fileData((std::istreambuf_iterator<char>(inFile)),
                                         std::istreambuf_iterator<char>());
    inFile.close();

    // Вычисляем размер данных после добавления паддинга (PKCS7)
    int blockSize = AES_BLOCK_SIZE;
    int paddedSize = ((fileData.size() / blockSize) + 1) * blockSize;

    // Создаем контекст EVP
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        std::cerr << "Ошибка: не удалось создать контекст EVP" << std::endl;
        return false;
    }

    // Инициализируем шифрование
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, header.iv) != 1) {
        std::cerr << "Ошибка: не удалось инициализировать шифрование" << std::endl;
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // Буфер для зашифрованных данных
    std::vector<unsigned char> encryptedData(paddedSize + blockSize);
    int len = 0;
    int ciphertextLen = 0;

    // Шифруем данные
    if (EVP_EncryptUpdate(ctx, encryptedData.data(), &len, fileData.data(), fileData.size()) != 1) {
        std::cerr << "Ошибка: шифрование не удалось" << std::endl;
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    ciphertextLen = len;

    // Финализируем шифрование (добавляем паддинг)
    if (EVP_EncryptFinal_ex(ctx, encryptedData.data() + len, &len) != 1) {
        std::cerr << "Ошибка: не удалось завершить шифрование" << std::endl;
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    ciphertextLen += len;

    EVP_CIPHER_CTX_free(ctx);

    // Записываем зашифрованный файл
    std::ofstream outFile(outputFile, std::ios::binary);
    if (!outFile) {
        std::cerr << "Ошибка: не удалось создать файл " << outputFile << std::endl;
        return false;
    }

    // Записываем заголовок (соль + IV)
    outFile.write(reinterpret_cast<char*>(&header), sizeof(FileHeader));
    
    // Записываем зашифрованные данные
    outFile.write(reinterpret_cast<char*>(encryptedData.data()), ciphertextLen);
    outFile.close();

    std::cout << "Файл успешно зашифрован: " << outputFile << std::endl;
    return true;
}

// Дешифрование файла
bool decryptFile(const std::string& inputFile, const std::string& outputFile, const std::string& password) {
    // Открываем зашифрованный файл
    std::ifstream inFile(inputFile, std::ios::binary);
    if (!inFile) {
        std::cerr << "Ошибка: не удалось открыть файл " << inputFile << std::endl;
        return false;
    }

    // Читаем заголовок
    FileHeader header;
    inFile.read(reinterpret_cast<char*>(&header), sizeof(FileHeader));
    if (!inFile) {
        std::cerr << "Ошибка: неверный формат зашифрованного файла" << std::endl;
        return false;
    }

    // Генерируем ключ из пароля с использованием соли из заголовка
    unsigned char key[KEY_SIZE];
    if (!deriveKey(password, header.salt, key)) {
        std::cerr << "Ошибка: не удалось сгенерировать ключ" << std::endl;
        return false;
    }

    // Читаем зашифрованные данные
    std::vector<unsigned char> encryptedData((std::istreambuf_iterator<char>(inFile)),
                                              std::istreambuf_iterator<char>());
    inFile.close();

    // Создаем контекст EVP
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        std::cerr << "Ошибка: не удалось создать контекст EVP" << std::endl;
        return false;
    }

    // Инициализируем дешифрование
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, header.iv) != 1) {
        std::cerr << "Ошибка: не удалось инициализировать дешифрование" << std::endl;
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // Буфер для расшифрованных данных
    std::vector<unsigned char> decryptedData(encryptedData.size() + AES_BLOCK_SIZE);
    int len = 0;
    int plaintextLen = 0;

    // Дешифруем данные
    if (EVP_DecryptUpdate(ctx, decryptedData.data(), &len, encryptedData.data(), encryptedData.size()) != 1) {
        std::cerr << "Ошибка: дешифрование не удалось (неверный пароль или поврежденный файл)" << std::endl;
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    plaintextLen = len;

    // Финализируем дешифрование (удаляем паддинг)
    if (EVP_DecryptFinal_ex(ctx, decryptedData.data() + len, &len) != 1) {
        std::cerr << "Ошибка: не удалось завершить дешифрование (неверный пароль или поврежденный файл)" << std::endl;
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    plaintextLen += len;

    EVP_CIPHER_CTX_free(ctx);

    // Записываем расшифрованный файл
    std::ofstream outFile(outputFile, std::ios::binary);
    if (!outFile) {
        std::cerr << "Ошибка: не удалось создать файл " << outputFile << std::endl;
        return false;
    }

    outFile.write(reinterpret_cast<char*>(decryptedData.data()), plaintextLen);
    outFile.close();

    std::cout << "Файл успешно расшифрован: " << outputFile << std::endl;
    return true;
}

void printUsage(const char* programName) {
    std::cout << "Использование:" << std::endl;
    std::cout << "  " << programName << " -e <input_file> <output_file.enc>  - Шифрование" << std::endl;
    std::cout << "  " << programName << " -d <input_file.enc> <output_file>  - Дешифрование" << std::endl;
}

int main(int argc, char* argv[]) {
    if (argc != 4) {
        printUsage(argv[0]);
        return 1;
    }

    std::string mode = argv[1];
    std::string inputFile = argv[2];
    std::string outputFile = argv[3];

    if (mode != "-e" && mode != "-d") {
        printUsage(argv[0]);
        return 1;
    }

    // Запрашиваем пароль у пользователя
    std::string password;
    std::cout << "Введите пароль: ";
    
    // Отключаем эхо для безопасного ввода пароля
    #ifdef _WIN32
        // Для Windows
        HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode = 0;
        GetConsoleMode(hStdin, &mode);
        SetConsoleMode(hStdin, mode & ~ENABLE_ECHO_INPUT);
        std::getline(std::cin, password);
        SetConsoleMode(hStdin, mode);
    #else
        // Для Linux/Unix
        system("stty -echo");
        std::getline(std::cin, password);
        system("stty echo");
    #endif
    
    std::cout << std::endl;

    if (password.empty()) {
        std::cerr << "Ошибка: пароль не может быть пустым" << std::endl;
        return 1;
    }

    bool success = false;
    if (mode == "-e") {
        success = encryptFile(inputFile, outputFile, password);
    } else {
        success = decryptFile(inputFile, outputFile, password);
    }

    return success ? 0 : 1;
}
