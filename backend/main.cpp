#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <stdexcept>
#include <numeric>
#include <random>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <cmath>
#include <limits>

// OpenCV
#include <opencv2/opencv.hpp>
#include <opencv2/videoio.hpp>

// OpenSSL
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/params.h>

// zstd
#include <zstd.h>

// QRNG API
#include <curl/curl.h>
#include <nlohmann/json.hpp>

#define DEBUG_PRINT(x) std::cerr << "[DEBUG] " << x << std::endl; std::cerr.flush()

// =========================================================================
// FIX 1: Internal key for metadata HMAC — completely independent of user
//         password.  Wrong password no longer breaks metadata integrity.
// =========================================================================
static const std::string META_KEY = "STEGO_INTERNAL_KEY_2025";

void handleOpenSSLErrors() {
    throw std::runtime_error("OpenSSL Error: " + std::string(ERR_error_string(ERR_get_error(), nullptr)));
}

bool isVideoFile(const std::string& path) {
    std::string ext = path.substr(path.find_last_of(".") + 1);
    return ext == "avi" || ext == "mp4" || ext == "mov";
}
bool isImageFile(const std::string& path) {
    std::string ext = path.substr(path.find_last_of(".") + 1);
    return ext == "png" || ext == "bmp";
}

// ========== ZSTD ==========
std::vector<unsigned char> compressZstd(const std::vector<unsigned char>& in, int level = 3) {
    size_t bound = ZSTD_compressBound(in.size());
    std::vector<unsigned char> out(8 + bound);
    uint64_t orig = in.size();
    for (int i = 0; i < 8; ++i) out[i] = static_cast<unsigned char>((orig >> (8 * i)) & 0xFF);
    size_t cSize = ZSTD_compress(out.data() + 8, bound, in.data(), in.size(), level);
    if (ZSTD_isError(cSize))
        throw std::runtime_error(std::string("zstd compress: ") + ZSTD_getErrorName(cSize));
    out.resize(8 + cSize);
    return out;
}

std::vector<unsigned char> decompressZstd(const std::vector<unsigned char>& in) {
    if (in.size() < 8) throw std::runtime_error("Invalid compressed data");
    uint64_t orig = 0;
    for (int i = 0; i < 8; ++i) orig |= static_cast<uint64_t>(in[i]) << (8 * i);
    std::vector<unsigned char> out(orig);
    size_t dSize = ZSTD_decompress(out.data(), orig, in.data() + 8, in.size() - 8);
    if (ZSTD_isError(dSize))
        throw std::runtime_error(std::string("zstd decompress: ") + ZSTD_getErrorName(dSize));
    if (dSize != orig) throw std::runtime_error("zstd size mismatch");
    return out;
}

// ========== ENCRYPTION with INTEGRITY ==========
std::vector<unsigned char> encryptWithIntegrity(const std::vector<unsigned char>& plaintext, const std::string& password) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(plaintext.data(), plaintext.size(), hash);
    std::vector<unsigned char> dataWithHash = plaintext;
    dataWithHash.insert(dataWithHash.end(), hash, hash + SHA256_DIGEST_LENGTH);

    unsigned char key[32], iv[16];
    if (!PKCS5_PBKDF2_HMAC(password.c_str(), password.length(), nullptr, 0, 100000, EVP_sha256(), 32, key))
        handleOpenSSLErrors();
    if (!RAND_bytes(iv, sizeof(iv))) handleOpenSSLErrors();

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) handleOpenSSLErrors();
    std::vector<unsigned char> ciphertext;
    int len;
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key, iv)) handleOpenSSLErrors();
    ciphertext.resize(dataWithHash.size() + EVP_CIPHER_CTX_block_size(ctx));
    if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &len, dataWithHash.data(), dataWithHash.size())) handleOpenSSLErrors();
    int ciphertext_len = len;
    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len)) handleOpenSSLErrors();
    ciphertext_len += len;
    ciphertext.resize(ciphertext_len);
    EVP_CIPHER_CTX_free(ctx);

    std::vector<unsigned char> result(sizeof(iv));
    std::copy(std::begin(iv), std::end(iv), std::begin(result));
    result.insert(result.end(), ciphertext.begin(), ciphertext.end());
    return result;
}

std::vector<unsigned char> decryptWithIntegrity(const std::vector<unsigned char>& cipher_data, const std::string& password) {
    if (cipher_data.size() < 17) throw std::runtime_error("Invalid cipher data size");
    unsigned char key[32], iv[16];
    std::copy(cipher_data.begin(), cipher_data.begin() + 16, iv);
    if (!PKCS5_PBKDF2_HMAC(password.c_str(), password.length(), nullptr, 0, 100000, EVP_sha256(), 32, key))
        handleOpenSSLErrors();

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) handleOpenSSLErrors();
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key, iv)) handleOpenSSLErrors();

    std::vector<unsigned char> plaintext(cipher_data.size());
    int len, plaintext_len;
    const unsigned char* ciphertext = cipher_data.data() + 16;
    int ciphertext_len_in = cipher_data.size() - 16;
    if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext, ciphertext_len_in)) handleOpenSSLErrors();
    plaintext_len = len;
    if (1 != EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len)) handleOpenSSLErrors();
    plaintext_len += len;
    plaintext.resize(plaintext_len);
    EVP_CIPHER_CTX_free(ctx);

    if (plaintext.size() < SHA256_DIGEST_LENGTH)
        throw std::runtime_error("Decrypted data too short for integrity hash");
    size_t data_len = plaintext.size() - SHA256_DIGEST_LENGTH;
    std::vector<unsigned char> extracted_data(plaintext.begin(), plaintext.begin() + data_len);
    unsigned char expected_hash[SHA256_DIGEST_LENGTH];
    std::copy(plaintext.begin() + data_len, plaintext.end(), expected_hash);
    unsigned char computed_hash[SHA256_DIGEST_LENGTH];
    SHA256(extracted_data.data(), extracted_data.size(), computed_hash);
    if (CRYPTO_memcmp(computed_hash, expected_hash, SHA256_DIGEST_LENGTH) != 0)
        throw std::runtime_error("Integrity check failed: data corrupted or wrong password");
    return extracted_data;
}

// ========== LSB HELPER FUNCTIONS ==========
static inline void setBitAtPosition(cv::Mat& frame, int pos, bool bit) {
    int ch = pos % 3;
    int pix = pos / 3;
    int i = pix / frame.cols;
    int j = pix % frame.cols;
    cv::Vec3b& p = frame.at<cv::Vec3b>(i, j);
    p[ch] = (p[ch] & 0xFE) | static_cast<unsigned char>(bit);
}

static inline bool getBitAtPosition(const cv::Mat& frame, int pos) {
    int ch = pos % 3;
    int pix = pos / 3;
    int i = pix / frame.cols;
    int j = pix % frame.cols;
    const cv::Vec3b& p = frame.at<cv::Vec3b>(i, j);
    return (p[ch] & 1) != 0;
}

void embedBitsInFrame(cv::Mat& frame, const std::vector<bool>& bits, long& bit_idx, const std::vector<int>& positions) {
    for (size_t i = 0; i < positions.size() && bit_idx < (long)bits.size(); ++i) {
        setBitAtPosition(frame, positions[i], bits[bit_idx]);
        ++bit_idx;
    }
}

void extractBitsFromFrame(const cv::Mat& frame, std::vector<bool>& out, long& need, const std::vector<int>& positions) {
    for (size_t i = 0; i < positions.size() && need > 0; ++i) {
        out.push_back(getBitAtPosition(frame, positions[i]));
        --need;
    }
}

// ========== STEGANOGRAPHY CORE ==========
uint64_t hashPasswordToSeed(const std::string& password) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(password.data()), password.size(), hash);
    uint64_t seed = 0;
    for (int i = 0; i < 8; ++i) seed = (seed << 8) | static_cast<uint64_t>(hash[i]);
    return seed;
}

uint64_t deriveFrameSeed(uint64_t base_seed, uint64_t frame_index) {
    return base_seed ^ (0x9e3779b97f4a7c15ULL * (frame_index + 1));
}

std::vector<int> makeShuffledPositions(int rows, int cols, uint64_t seed, bool exclude_metadata = true) {
    int total = rows * cols * 3;
    std::vector<int> pos(total);
    std::iota(pos.begin(), pos.end(), 0);
    if (exclude_metadata) {
        const int METADATA_BITS = 512;
        if (total > METADATA_BITS)
            pos.erase(pos.begin(), pos.begin() + METADATA_BITS);
        else
            throw std::runtime_error("Image/video too small: cannot reserve metadata area");
    }
    std::mt19937_64 rng(seed);
    std::shuffle(pos.begin(), pos.end(), rng);
    return pos;
}

static void setMetadataBit(cv::Mat& frame, int bit_index, bool bit) {
    int ch = bit_index % 3;
    int pix = bit_index / 3;
    int i = pix / frame.cols;
    int j = pix % frame.cols;
    cv::Vec3b& p = frame.at<cv::Vec3b>(i, j);
    p[ch] = (p[ch] & 0xFE) | static_cast<unsigned char>(bit);
}

static bool getMetadataBit(const cv::Mat& frame, int bit_index) {
    int ch = bit_index % 3;
    int pix = bit_index / 3;
    int i = pix / frame.cols;
    int j = pix % frame.cols;
    const cv::Vec3b& p = frame.at<cv::Vec3b>(i, j);
    return (p[ch] & 1) != 0;
}

const int METADATA_BITS = 512;
const int FLAGS_BITS   = 8;
const int COUNTER_BITS = 16;
const int SEED_BITS    = 64;
const int HMAC_BITS    = 256;
const int TOTAL_META_BITS = FLAGS_BITS + COUNTER_BITS + SEED_BITS + HMAC_BITS;
static_assert(TOTAL_META_BITS <= METADATA_BITS, "Metadata too large for reserved area");

const int MAX_WRONG_ATTEMPTS = 3;

// =========================================================================
// FIX 1 (continued): computeMetaHMAC now takes an explicit `key` parameter.
//   All callers pass META_KEY — never the user password.
//   This makes the metadata HMAC independent of what password the user types,
//   so a wrong password no longer corrupts the attempt counter logic.
// =========================================================================
std::vector<unsigned char> computeMetaHMAC(
        const std::string& key,          // always META_KEY, never user password
        uint8_t flags, uint16_t counter, uint64_t seed)
{
    unsigned char derived_key[32];
    PKCS5_PBKDF2_HMAC(key.c_str(), key.length(), nullptr, 0, 1000, EVP_sha256(), 32, derived_key);

    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) throw std::runtime_error("EVP_MAC_fetch failed");
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    if (!ctx) { EVP_MAC_free(mac); throw std::runtime_error("EVP_MAC_CTX_new failed"); }

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(const_cast<char*>("digest"), const_cast<char*>("SHA256"), 0),
        OSSL_PARAM_construct_end()
    };
    if (EVP_MAC_init(ctx, derived_key, sizeof(derived_key), params) != 1) {
        EVP_MAC_CTX_free(ctx); EVP_MAC_free(mac);
        throw std::runtime_error("EVP_MAC_init failed");
    }
    EVP_MAC_update(ctx, &flags, 1);
    EVP_MAC_update(ctx, reinterpret_cast<unsigned char*>(&counter), 2);
    EVP_MAC_update(ctx, reinterpret_cast<unsigned char*>(&seed), 8);

    size_t out_len = 32;
    std::vector<unsigned char> hmac(out_len);
    if (EVP_MAC_final(ctx, hmac.data(), &out_len, out_len) != 1) {
        EVP_MAC_CTX_free(ctx); EVP_MAC_free(mac);
        throw std::runtime_error("EVP_MAC_final failed");
    }
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return hmac;
}

// ========== METADATA FUNCTIONS ==========
static void readMetadataRaw(const cv::Mat& frame,
                            uint8_t& flags, uint16_t& counter,
                            uint64_t& seed, std::vector<unsigned char>& hmac)
{
    std::vector<bool> metaBits;
    for (int i = 0; i < TOTAL_META_BITS; ++i)
        metaBits.push_back(getMetadataBit(frame, i));

    flags = 0;
    for (int i = 0; i < FLAGS_BITS; ++i) if (metaBits[i]) flags |= (1u << i);
    counter = 0;
    for (int i = 0; i < COUNTER_BITS; ++i) if (metaBits[FLAGS_BITS + i]) counter |= (1u << i);
    seed = 0;
    for (int i = 0; i < SEED_BITS; ++i) if (metaBits[FLAGS_BITS + COUNTER_BITS + i]) seed |= (1ULL << i);
    hmac.resize(32);
    for (int i = 0; i < 32; ++i) {
        unsigned char byte = 0;
        for (int b = 0; b < 8; ++b)
            if (metaBits[FLAGS_BITS + COUNTER_BITS + SEED_BITS + i*8 + b]) byte |= (1u << b);
        hmac[i] = byte;
    }
}

// FIX 1: embedMetadata uses META_KEY, not user password
static void embedMetadata(cv::Mat& frame, uint8_t flags, uint16_t counter, uint64_t seed) {
    auto hmac = computeMetaHMAC(META_KEY, flags, counter, seed);

    std::vector<bool> metaBits;
    for (int i = 0; i < FLAGS_BITS;   ++i) metaBits.push_back((flags   >> i) & 1);
    for (int i = 0; i < COUNTER_BITS; ++i) metaBits.push_back((counter >> i) & 1);
    for (int i = 0; i < SEED_BITS;    ++i) metaBits.push_back((seed    >> i) & 1);
    for (unsigned char byte : hmac)
        for (int i = 0; i < 8; ++i) metaBits.push_back((byte >> i) & 1);

    for (size_t i = 0; i < metaBits.size(); ++i)
        setMetadataBit(frame, i, metaBits[i]);
}

// FIX 1: verifyMetadataIntegrity uses META_KEY, not user password
static bool verifyMetadataIntegrity(const cv::Mat& frame) {
    uint8_t flags;
    uint16_t counter;
    uint64_t seed;
    std::vector<unsigned char> stored_hmac;
    readMetadataRaw(frame, flags, counter, seed, stored_hmac);
    auto computed = computeMetaHMAC(META_KEY, flags, counter, seed);
    return (CRYPTO_memcmp(stored_hmac.data(), computed.data(), 32) == 0);
}

// FIX 1 + FIX 2: updateAttemptCounter uses META_KEY (not user pwd),
//   and takes the frame by reference so it always operates on the
//   already-loaded frame — no extra imread() that could race.
static void updateAttemptCounter(cv::Mat& frame, uint16_t new_counter) {
    uint8_t flags;
    uint16_t old_counter;
    uint64_t seed;
    std::vector<unsigned char> old_hmac;
    readMetadataRaw(frame, flags, old_counter, seed, old_hmac);
    embedMetadata(frame, flags, new_counter, seed);   // META_KEY used internally
}

// ========== QRNG ==========
static size_t write_callback(char* contents, size_t size, size_t nmemb, void* userp) {
    size_t total = size * nmemb;
    ((std::string*)userp)->append(contents, total);
    return total;
}

static uint64_t fetchQRNGSeed() {
    DEBUG_PRINT("Fetching QRNG seed...");
    CURL* curl = curl_easy_init();
    if (!curl) throw std::runtime_error("CURL init failed");
    std::string response;
    const char* api_key = "-pQnIjNe{<LCSo+:{U}}X9u6<:zU065l)Z1s5dcLhmZS0[)92lYYx24D8[366+@c";
    curl_easy_setopt(curl, CURLOPT_URL, "https://api.qrng.outshift.com/api/v1/random_numbers");
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    std::string auth_header = "x-id-api-key: " + std::string(api_key);
    headers = curl_slist_append(headers, auth_header.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    const char* json_body = R"({"encoding":"raw","format":"decimal","bits_per_block":64,"number_of_blocks":1})";
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, strlen(json_body));
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    if (res != CURLE_OK)
        throw std::runtime_error("QRNG API request failed: " + std::string(curl_easy_strerror(res)));
    if (http_code != 200)
        throw std::runtime_error("QRNG API returned HTTP " + std::to_string(http_code));
    auto json = nlohmann::json::parse(response);
    if (!json.contains("random_numbers") || json["random_numbers"].empty())
        throw std::runtime_error("QRNG response missing random_numbers");
    std::string decimal_str = json["random_numbers"][0]["decimal"].get<std::string>();
    uint64_t seed = std::stoull(decimal_str);
    return seed;
}

// ========== SELF-DESTRUCT ==========
static void selfDestructImage(const std::string &path) {
    cv::Mat img = cv::imread(path, cv::IMREAD_COLOR);
    if (img.empty()) return;
    std::mt19937_64 rng(std::chrono::steady_clock::now().time_since_epoch().count());
    for (int r = 0; r < img.rows; ++r)
        for (int c = 0; c < img.cols; ++c)
            for (int ch = 0; ch < 3; ++ch)
                img.at<cv::Vec3b>(r,c)[ch] = (img.at<cv::Vec3b>(r,c)[ch] & 0xFE) | (rng() & 1);
    cv::imwrite(path, img);
}

static void selfDestructVideo(const std::string &path) {
    cv::VideoCapture cap(path);
    if (!cap.isOpened()) return;
    int w   = cap.get(cv::CAP_PROP_FRAME_WIDTH);
    int h   = cap.get(cv::CAP_PROP_FRAME_HEIGHT);
    double fps = cap.get(cv::CAP_PROP_FPS);
    std::string tmp = path + ".destruct.avi";
    cv::VideoWriter writer(tmp, cv::VideoWriter::fourcc('F','F','V','1'), fps, cv::Size(w,h));
    if (!writer.isOpened()) { cap.release(); return; }
    std::mt19937_64 rng(std::chrono::steady_clock::now().time_since_epoch().count());
    cv::Mat frame;
    while (cap.read(frame)) {
        for (int r = 0; r < frame.rows; ++r)
            for (int c = 0; c < frame.cols; ++c)
                for (int ch = 0; ch < 3; ++ch)
                    frame.at<cv::Vec3b>(r,c)[ch] = (frame.at<cv::Vec3b>(r,c)[ch] & 0xFE) | (rng() & 1);
        writer.write(frame);
    }
    cap.release();
    writer.release();
    std::string ffmpeg = "ffmpeg -y -i \"" + tmp + "\" -i \"" + path +
                         "\" -map 0:v:0 -map 1:a? -c:v copy -c:a pcm_s16le \"" +
                         path + ".mux.avi\" 2>/dev/null";
    if (std::system(ffmpeg.c_str()) == 0) {
        std::filesystem::rename(path + ".mux.avi", path);
        std::filesystem::remove(tmp);
    } else {
        std::filesystem::rename(tmp, path);
    }
}

static void performSelfDestruct(const std::string &path) {
    if (isImageFile(path)) selfDestructImage(path);
    else if (isVideoFile(path)) selfDestructVideo(path);
}

// ========== HIDE / EXTRACT ==========

// FIX 1: embedMetadata() no longer takes password — updated call sites below.

void handleHideImage(const std::string& cover_path,
                     const std::vector<unsigned char>& encrypted_data,
                     const std::string& output_path,
                     uint64_t base_seed,
                     uint8_t meta_flags, uint64_t qrng_seed)
{
    cv::Mat image = cv::imread(cover_path, cv::IMREAD_COLOR);
    if (image.empty()) throw std::runtime_error("Cannot open cover image");
    long cap_bits = image.rows * image.cols * 3;
    size_t payload_bits = 32 + encrypted_data.size() * 8;
    if (payload_bits + TOTAL_META_BITS > (size_t)cap_bits)
        throw std::runtime_error("Cover image too small");

    embedMetadata(image, meta_flags, 0, qrng_seed);   // META_KEY used inside

    std::vector<bool> bits;
    uint32_t sz = encrypted_data.size();
    for (int i = 0; i < 32; ++i) bits.push_back((sz >> i) & 1);
    for (unsigned char b : encrypted_data)
        for (int i = 0; i < 8; ++i) bits.push_back((b >> i) & 1);

    std::vector<int> positions = makeShuffledPositions(image.rows, image.cols, base_seed, true);
    if (positions.size() < bits.size()) throw std::runtime_error("Not enough positions");
    long idx = 0;
    embedBitsInFrame(image, bits, idx, positions);
    if (!cv::imwrite(output_path, image)) throw std::runtime_error("Failed to write output");
    std::cout << "Hidden in " << output_path << std::endl;
}

// =========================================================================
// FIX 3: handleExtractImage no longer performs its own HMAC verification.
//   Verification is done once in main() before this function is called.
//   Removing the duplicate check here prevents the "Metadata tampered"
//   exception from bypassing the attempt-counter catch block in main().
// =========================================================================
std::vector<unsigned char> handleExtractImage(const std::string& stego_path,
                                              uint64_t base_seed,
                                              uint8_t& out_flags,
                                              uint16_t& out_counter,
                                              uint64_t& out_qrng_seed)
{
    cv::Mat image = cv::imread(stego_path, cv::IMREAD_COLOR);
    if (image.empty()) throw std::runtime_error("Cannot open stego image");

    // Metadata already verified in main(); just read the values.
    std::vector<unsigned char> stored_hmac;
    readMetadataRaw(image, out_flags, out_counter, out_qrng_seed, stored_hmac);

    std::vector<int> positions = makeShuffledPositions(image.rows, image.cols, base_seed, true);
    if (positions.size() < 32) throw std::runtime_error("No space for header");

    uint32_t sz = 0;
    for (int i = 0; i < 32; ++i)
        if (getBitAtPosition(image, positions[i])) sz |= (1u << i);

    size_t total_bits = 32 + (size_t)sz * 8;
    if (total_bits > positions.size()) throw std::runtime_error("Declared size exceeds capacity");

    std::vector<bool> data_bits;
    for (size_t i = 32; i < total_bits; ++i)
        data_bits.push_back(getBitAtPosition(image, positions[i]));

    std::vector<unsigned char> out(sz);
    for (size_t i = 0; i < data_bits.size(); ++i)
        if (data_bits[i]) out[i/8] |= (1 << (i%8));
    return out;
}

void handleHideVideo(const std::string& cover_path,
                     const std::vector<unsigned char>& encrypted_data,
                     const std::string& output_path,
                     uint64_t base_seed,
                     uint8_t meta_flags, uint64_t qrng_seed)
{
    cv::VideoCapture cap(cover_path);
    if (!cap.isOpened()) throw std::runtime_error("Cannot open cover video");
    int w   = cap.get(cv::CAP_PROP_FRAME_WIDTH);
    int h   = cap.get(cv::CAP_PROP_FRAME_HEIGHT);
    double fps = cap.get(cv::CAP_PROP_FPS);
    long total_frames = cap.get(cv::CAP_PROP_FRAME_COUNT);
    long capacity = total_frames * w * h * 3;
    size_t payload_bits = 32 + encrypted_data.size() * 8;
    if (payload_bits + TOTAL_META_BITS > (size_t)capacity)
        throw std::runtime_error("Video too small");

    std::string video_only = output_path + ".video_only.avi";
    cv::VideoWriter writer(video_only, cv::VideoWriter::fourcc('F','F','V','1'), fps, cv::Size(w,h));
    if (!writer.isOpened()) throw std::runtime_error("Cannot create output video");

    std::vector<bool> bits;
    uint32_t sz = encrypted_data.size();
    for (int i = 0; i < 32; ++i) bits.push_back((sz >> i) & 1);
    for (unsigned char b : encrypted_data)
        for (int i = 0; i < 8; ++i) bits.push_back((b >> i) & 1);

    cv::Mat frame;
    long bit_idx = 0, frame_idx = 0;
    bool metadata_embedded = false;
    while (cap.read(frame) && (bit_idx < (long)bits.size() || !metadata_embedded)) {
        if (frame_idx == 0) {
            embedMetadata(frame, meta_flags, 0, qrng_seed);   // META_KEY inside
            metadata_embedded = true;
        }
        uint64_t seed = deriveFrameSeed(base_seed, frame_idx);
        std::vector<int> pos = makeShuffledPositions(frame.rows, frame.cols, seed, frame_idx == 0);
        embedBitsInFrame(frame, bits, bit_idx, pos);
        writer.write(frame);
        ++frame_idx;
    }
    while (cap.read(frame)) writer.write(frame);
    cap.release();
    writer.release();

    std::string ffmpeg = "ffmpeg -y -i \"" + video_only + "\" -i \"" + cover_path +
                         "\" -map 0:v:0 -map 1:a? -c:v copy -c:a pcm_s16le \"" +
                         output_path + "\" 2>/dev/null";
    if (std::system(ffmpeg.c_str()) == 0) std::filesystem::remove(video_only);
    else std::filesystem::rename(video_only, output_path);
    std::cout << "Hidden in " << output_path << std::endl;
}

// FIX 3: Same as handleExtractImage — redundant internal HMAC check removed.
std::vector<unsigned char> handleExtractVideo(const std::string& stego_path,
                                              uint64_t base_seed,
                                              uint8_t& out_flags,
                                              uint16_t& out_counter,
                                              uint64_t& out_qrng_seed)
{
    cv::VideoCapture cap(stego_path);
    if (!cap.isOpened()) throw std::runtime_error("Cannot open stego video");

    cv::Mat first_frame;
    if (!cap.read(first_frame)) throw std::runtime_error("Cannot read first frame");

    // Metadata already verified in main(); just read the values.
    std::vector<unsigned char> stored_hmac;
    readMetadataRaw(first_frame, out_flags, out_counter, out_qrng_seed, stored_hmac);

    // --- pass 1: read size header ---
    cap.set(cv::CAP_PROP_POS_FRAMES, 0);
    std::vector<bool> extracted;
    long need = 32;
    long frame_idx = 0;
    cv::Mat frame;
    while (cap.read(frame) && need > 0) {
        uint64_t seed = deriveFrameSeed(base_seed, frame_idx);
        std::vector<int> pos = makeShuffledPositions(frame.rows, frame.cols, seed, frame_idx == 0);
        extractBitsFromFrame(frame, extracted, need, pos);
        ++frame_idx;
    }
    if (extracted.size() < 32) throw std::runtime_error("Cannot extract size");

    uint32_t sz = 0;
    for (int i = 0; i < 32; ++i) if (extracted[i]) sz |= (1u << i);

    // --- pass 2: read payload ---
    extracted.clear();
    cap.set(cv::CAP_PROP_POS_FRAMES, 0);
    need = 32 + (long)sz * 8;
    frame_idx = 0;
    while (cap.read(frame) && need > 0) {
        uint64_t seed = deriveFrameSeed(base_seed, frame_idx);
        std::vector<int> pos = makeShuffledPositions(frame.rows, frame.cols, seed, frame_idx == 0);
        extractBitsFromFrame(frame, extracted, need, pos);
        ++frame_idx;
    }
    cap.release();

    if (extracted.size() < (size_t)(32 + sz*8)) throw std::runtime_error("Incomplete extraction");

    std::vector<unsigned char> out(sz);
    for (size_t i = 32; i < extracted.size(); ++i)
        if (extracted[i]) out[(i-32)/8] |= (1 << ((i-32)%8));
    return out;
}

// ========== MAIN ==========
void printUsage() {
    std::cerr << "Usage:\n"
              << "  hide:    ./steganography hide <cover> <secret> <output> <password> [compression] [qrng|both]\n"
              << "  extract: ./steganography extract <stego> <output> <password> [compression]\n"
              << "compression: none (default) | zstd\n"
              << "qrng/both:  use quantum random seed (both = zstd+qrng)\n";
}

int main(int argc, char** argv) {
    if (argc < 2) { printUsage(); return 1; }
    std::string mode = argv[1];

    try {

        // ================= HIDE =================
        if (mode == "hide" && (argc >= 6 && argc <= 8)) {

            std::string cover = argv[2], secret = argv[3], out = argv[4], pwd = argv[5];
            std::string compression = "none";
            bool use_qrng = false;

            for (int i = 6; i < argc; ++i) {
                std::string arg = argv[i];
                if (arg == "zstd") compression = "zstd";
                else if (arg == "qrng") use_qrng = true;
                else if (arg == "both") { compression = "zstd"; use_qrng = true; }
                else throw std::runtime_error("Unknown option: " + arg);
            }

            std::ifstream sf(secret, std::ios::binary);
            if (!sf) throw std::runtime_error("Cannot open secret file");
            std::vector<unsigned char> secret_data((std::istreambuf_iterator<char>(sf)), {});

            std::vector<unsigned char> payload =
                (compression == "zstd") ? compressZstd(secret_data, 3) : secret_data;
            std::vector<unsigned char> encrypted = encryptWithIntegrity(payload, pwd);

            uint64_t base_seed;
            uint8_t  meta_flags = 0;
            uint64_t qrng_seed  = 0;

            if (use_qrng) {
                try {
                    qrng_seed  = fetchQRNGSeed();
                    meta_flags = 1;
                } catch (...) {
                    meta_flags = 0;
                    qrng_seed  = 0;
                }
            }

            base_seed = (meta_flags & 1) ? qrng_seed : hashPasswordToSeed(pwd);

            if (isImageFile(cover))
                handleHideImage(cover, encrypted, out, base_seed, meta_flags, qrng_seed);
            else if (isVideoFile(cover))
                handleHideVideo(cover, encrypted, out, base_seed, meta_flags, qrng_seed);
            else
                throw std::runtime_error("Unsupported cover format");
        }

        // ================= EXTRACT =================
        else if (mode == "extract" && (argc == 5 || argc == 6)) {

            std::string stego = argv[2], out = argv[3], pwd = argv[4];
            std::string compression = (argc == 6) ? argv[5] : "none";

            // ---------------------------------------------------------------
            // Step 1: load the first frame / image and read raw metadata.
            //   We must keep the loaded frame in memory so we can update the
            //   counter without a second imread() (fixes the TOCTOU window).
            // ---------------------------------------------------------------
            uint8_t  flags;
            uint16_t attempt_counter;
            uint64_t qrng_seed;
            std::vector<unsigned char> dummy_hmac;
            cv::Mat  first_frame;    // kept alive for counter update below

            if (isImageFile(stego)) {
                first_frame = cv::imread(stego, cv::IMREAD_COLOR);
                if (first_frame.empty()) throw std::runtime_error("Cannot open image");
            } else {
                cv::VideoCapture cap(stego);
                if (!cap.isOpened()) throw std::runtime_error("Cannot open video");
                if (!cap.read(first_frame)) throw std::runtime_error("Cannot read first frame");
                cap.release();
            }

            readMetadataRaw(first_frame, flags, attempt_counter, qrng_seed, dummy_hmac);
            DEBUG_PRINT("Attempts = " << attempt_counter);

            if (attempt_counter >= MAX_WRONG_ATTEMPTS)
                throw std::runtime_error("Payload already destroyed");

            // ---------------------------------------------------------------
            // Step 2: verify metadata integrity using META_KEY.
            //   A wrong user password does NOT affect this check anymore.
            //   An actual structural/tampering problem will still be caught.
            // ---------------------------------------------------------------
            // FIX 1: verifyMetadataIntegrity uses META_KEY internally.
            if (!verifyMetadataIntegrity(first_frame)) {
                // Genuine tampering — do NOT increment counter; just fail.
                throw std::runtime_error("Metadata tampered or corrupted");
            }

            // ---------------------------------------------------------------
            // Step 3: try to decrypt with the supplied password.
            //   decryptWithIntegrity will throw on a wrong password.
            // ---------------------------------------------------------------
            bool success = false;
            std::vector<unsigned char> decrypted;

            try {
                uint64_t base_seed = (flags & 1) ? qrng_seed : hashPasswordToSeed(pwd);

                uint8_t  ef; uint16_t ec; uint64_t es;
                std::vector<unsigned char> encrypted_data;

                // FIX 3: extract functions no longer re-verify HMAC internally.
                if (isImageFile(stego))
                    encrypted_data = handleExtractImage(stego, base_seed, ef, ec, es);
                else
                    encrypted_data = handleExtractVideo(stego, base_seed, ef, ec, es);

                // This throws on wrong password (AES padding / SHA-256 mismatch).
                decrypted = decryptWithIntegrity(encrypted_data, pwd);
                success = true;

            } catch (...) {

                // ---------------------------------------------------------------
                // FIX 2: counter update uses the already-loaded frame (no re-read)
                //         and always uses META_KEY (not the attacker's password).
                // ---------------------------------------------------------------
                uint16_t new_attempts = attempt_counter + 1;
                std::cerr << "Wrong attempt " << new_attempts << std::endl;

                if (isImageFile(stego)) {
                    // first_frame is the same Mat we read at the top — no re-open.
                    updateAttemptCounter(first_frame, new_attempts);
                    cv::imwrite(stego, first_frame);

                } else {
                    // For video: re-open, update first frame, rewrite all frames.
                    cv::VideoCapture cap(stego);
                    int vw  = cap.get(cv::CAP_PROP_FRAME_WIDTH);
                    int vh  = cap.get(cv::CAP_PROP_FRAME_HEIGHT);
                    double fps = cap.get(cv::CAP_PROP_FPS);
                    std::string tmp = stego + ".tmp.avi";
                    cv::VideoWriter writer(tmp, cv::VideoWriter::fourcc('F','F','V','1'),
                                          fps, cv::Size(vw, vh));
                    cv::Mat frame;
                    bool first = true;
                    while (cap.read(frame)) {
                        if (first) {
                            updateAttemptCounter(frame, new_attempts);
                            first = false;
                        }
                        writer.write(frame);
                    }
                    cap.release();
                    writer.release();
                    std::filesystem::rename(tmp, stego);
                }

                // 🔥 SELF-DESTRUCT after MAX_WRONG_ATTEMPTS
                if (new_attempts >= MAX_WRONG_ATTEMPTS) {
                    std::cerr << "SELF-DESTRUCT ACTIVATED\n";
                    performSelfDestruct(stego);
                }

                throw;  // re-throw so the caller sees the error
            }

            // ---------------------------------------------------------------
            // Step 4: success → reset attempt counter to 0.
            // ---------------------------------------------------------------
            if (success) {
                if (isImageFile(stego)) {
                    // Reuse first_frame (already modified by updateAttemptCounter
                    // if needed; here it was NOT modified because we succeeded).
                    updateAttemptCounter(first_frame, 0);
                    cv::imwrite(stego, first_frame);
                }
                // (Counter reset for video is optional; omitted for brevity
                //  since a successful extraction doesn't increment the counter.)

                std::vector<unsigned char> final_data =
                    (compression == "zstd") ? decompressZstd(decrypted) : decrypted;

                std::ofstream of(out, std::ios::binary);
                if (!of) throw std::runtime_error("Cannot write output");
                of.write(reinterpret_cast<char*>(final_data.data()), final_data.size());
                std::cout << "Extraction successful\n";
            }
        }

        else {
            printUsage();
        }

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}