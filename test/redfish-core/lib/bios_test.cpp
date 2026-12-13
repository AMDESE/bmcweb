#include "bios.hpp"

#include <openssl/evp.h>
#include <unistd.h>
#include <zlib.h>

#include <nlohmann/json.hpp>

#include <array>
#include <cctype>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <string>

#include <gtest/gtest.h>

namespace redfish
{
namespace
{

// The registry that ships with the BIOS image is installed on the BMC as a
// file and served as is. A missing or invalid file must not be served.
TEST(BiosRegistry, ReadsRegistryFile)
{
    std::filesystem::path p =
        std::filesystem::temp_directory_path() / "bios_registry_test.json";
    {
        std::ofstream f(p);
        f << R"({"Id":"BiosAttributeRegistry","RegistryEntries":{"Attributes":[],"Dependencies":[]}})";
    }
    nlohmann::json j = readBiosRegistryFile(p.string());
    ASSERT_TRUE(j.is_object());
    EXPECT_EQ(j["Id"], "BiosAttributeRegistry");
    EXPECT_TRUE(j["RegistryEntries"].contains("Dependencies"));
    std::filesystem::remove(p);
}

TEST(BiosRegistry, MissingOrInvalidRegistryFileIsNotServed)
{
    EXPECT_FALSE(
        readBiosRegistryFile("/nonexistent/registry.json").is_object());

    std::filesystem::path p =
        std::filesystem::temp_directory_path() / "bios_registry_bad.json";
    {
        std::ofstream f(p);
        f << "not json";
    }
    EXPECT_FALSE(readBiosRegistryFile(p.string()).is_object());
    std::filesystem::remove(p);
}

// The shipped registry is streamed as is when it is a non-empty regular file.
TEST(BiosRegistry, StreamableRegistryFile)
{
    std::filesystem::path p =
        std::filesystem::temp_directory_path() / "bios_registry_stream.json";
    {
        std::ofstream f(p);
        f << "{}";
    }
    EXPECT_TRUE(canStreamBiosRegistryFile(p.string()));
    std::filesystem::remove(p);
}

TEST(BiosRegistry, MissingEmptyOrDirectoryIsNotStreamed)
{
    EXPECT_FALSE(canStreamBiosRegistryFile("/nonexistent/registry.json"));

    std::filesystem::path empty =
        std::filesystem::temp_directory_path() / "bios_registry_empty.json";
    {
        std::ofstream f(empty);
    }
    EXPECT_FALSE(canStreamBiosRegistryFile(empty.string()));
    std::filesystem::remove(empty);

    EXPECT_FALSE(canStreamBiosRegistryFile(
        std::filesystem::temp_directory_path().string()));
}

// ---- Gzip upload of the registry (BIOS sends the blob stored in its image)
// ----

std::string gzipOf(const std::string& in)
{
    z_stream zs{};
    deflateInit2(&zs, Z_BEST_COMPRESSION, Z_DEFLATED, 15 + 16, 8,
                 Z_DEFAULT_STRATEGY);
    std::string out(deflateBound(&zs, in.size()) + 32, '\0');
    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
    zs.avail_in = static_cast<uInt>(in.size());
    zs.next_out = reinterpret_cast<Bytef*>(out.data());
    zs.avail_out = static_cast<uInt>(out.size());
    deflate(&zs, Z_FINISH);
    out.resize(zs.total_out);
    deflateEnd(&zs);
    return out;
}

std::string sha256Hex(const std::string& in)
{
    std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
    unsigned int len = 0;
    EVP_Digest(in.data(), in.size(), md.data(), &len, EVP_sha256(), nullptr);
    std::string hex;
    for (unsigned int i = 0; i < len; i++)
    {
        hex += std::format("{:02x}", md[i]);
    }
    return hex;
}

std::string slurp(const std::filesystem::path& p)
{
    std::ifstream f(p);
    return std::string((std::istreambuf_iterator<char>(f)),
                       std::istreambuf_iterator<char>());
}

class GzippedRegistryUpload : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        dir = std::filesystem::temp_directory_path() /
              std::format("bios_reg_up_{}", ::getpid());
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        path = (dir / "BiosAttributeRegistry.json").string();
    }
    void TearDown() override
    {
        std::filesystem::remove_all(dir);
    }
    std::filesystem::path dir;
    std::string path;
    const std::string doc =
        R"({"Id":"BiosAttributeRegistry","RegistryEntries":{"Attributes":[],"Dependencies":[]}})";
};

TEST_F(GzippedRegistryUpload,
       StoresTheDecompressedRegistryAndReportsItsIdentity)
{
    EXPECT_EQ(storeGzippedBiosRegistry(gzipOf(doc), sha256Hex(doc), path),
              BiosRegistryStore::Stored);
    EXPECT_EQ(slurp(path), doc);
    EXPECT_EQ(storedBiosRegistryIdentity(path), sha256Hex(doc));
}

TEST_F(GzippedRegistryUpload, ChecksumIsComparedWithoutRegardToCase)
{
    std::string upper = sha256Hex(doc);
    for (char& c : upper)
    {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    EXPECT_EQ(storeGzippedBiosRegistry(gzipOf(doc), upper, path),
              BiosRegistryStore::Stored);
}

TEST_F(GzippedRegistryUpload, WrongChecksumKeepsTheStoredRegistry)
{
    ASSERT_EQ(storeGzippedBiosRegistry(gzipOf(doc), sha256Hex(doc), path),
              BiosRegistryStore::Stored);
    std::string other = R"({"Id":"Other"})";
    EXPECT_EQ(storeGzippedBiosRegistry(gzipOf(other), sha256Hex(doc), path),
              BiosRegistryStore::BadChecksum);
    EXPECT_EQ(slurp(path), doc);
    EXPECT_EQ(storedBiosRegistryIdentity(path), sha256Hex(doc));
}

TEST_F(GzippedRegistryUpload, NotGzipIsRejected)
{
    EXPECT_EQ(storeGzippedBiosRegistry(doc, sha256Hex(doc), path),
              BiosRegistryStore::BadGzip);
    EXPECT_FALSE(std::filesystem::exists(path));
}

TEST_F(GzippedRegistryUpload, TruncatedGzipIsRejected)
{
    std::string gz = gzipOf(doc);
    gz.resize(gz.size() / 2);
    EXPECT_EQ(storeGzippedBiosRegistry(gz, sha256Hex(doc), path),
              BiosRegistryStore::BadGzip);
    EXPECT_FALSE(std::filesystem::exists(path));
}

TEST_F(GzippedRegistryUpload,
       ContentThatIsNotJsonIsRejectedEvenWithAMatchingChecksum)
{
    std::string junk = "not json";
    EXPECT_EQ(storeGzippedBiosRegistry(gzipOf(junk), sha256Hex(junk), path),
              BiosRegistryStore::BadJson);
    EXPECT_FALSE(std::filesystem::exists(path));
}

TEST_F(GzippedRegistryUpload, NoTemporaryFileIsLeftBehind)
{
    ASSERT_EQ(storeGzippedBiosRegistry(gzipOf(doc), sha256Hex(doc), path),
              BiosRegistryStore::Stored);
    std::string other = R"({"Id":"Other"})";
    storeGzippedBiosRegistry(gzipOf(other), "00", path);
    size_t files = 0;
    for (const auto& e : std::filesystem::directory_iterator(dir))
    {
        files++;
        EXPECT_EQ(
            e.path().filename().string().rfind("BiosAttributeRegistry.json", 0),
            0U);
    }
    EXPECT_LE(files, 2U); // the registry and its checksum file
}

TEST_F(GzippedRegistryUpload, IdentityIsEmptyWhenNothingIsStored)
{
    EXPECT_EQ(storedBiosRegistryIdentity(path), "");
}

TEST_F(GzippedRegistryUpload, ClearRemovesTheRegistryAndItsIdentity)
{
    ASSERT_EQ(storeGzippedBiosRegistry(gzipOf(doc), sha256Hex(doc), path),
              BiosRegistryStore::Stored);
    EXPECT_TRUE(clearStoredBiosRegistry(path));
    EXPECT_FALSE(std::filesystem::exists(path));
    EXPECT_EQ(storedBiosRegistryIdentity(path), "");
    EXPECT_TRUE(clearStoredBiosRegistry(path)); // already gone is fine
}

TEST_F(GzippedRegistryUpload, IdentityFollowsTheFileNotAStaleChecksumFile)
{
    // A registry put in place by something else (no checksum file) has no
    // identity, so the BIOS will send its own copy.
    {
        std::ofstream f(path);
        f << doc;
    }
    EXPECT_EQ(storedBiosRegistryIdentity(path), "");
}

// ---- Content-Type of a gzip registry upload: application/gzip; sha256=<hex>
// ----

TEST(GzipUploadContentType, GzipWithChecksum)
{
    GzipUploadType t =
        parseGzipUploadContentType("application/gzip; sha256=abc123");
    EXPECT_TRUE(t.isGzip);
    EXPECT_EQ(t.sha256, "abc123");
}

TEST(GzipUploadContentType, NoSpaceAfterTheSemicolon)
{
    GzipUploadType t =
        parseGzipUploadContentType("application/gzip;sha256=abc123");
    EXPECT_TRUE(t.isGzip);
    EXPECT_EQ(t.sha256, "abc123");
}

TEST(GzipUploadContentType,
     MediaTypeIsCaseInsensitiveAndOtherParametersAreSkipped)
{
    GzipUploadType t = parseGzipUploadContentType(
        "Application/GZIP; charset=binary; sha256=ab12");
    EXPECT_TRUE(t.isGzip);
    EXPECT_EQ(t.sha256, "ab12");
}

TEST(GzipUploadContentType, QuotedChecksumIsUnquoted)
{
    GzipUploadType t =
        parseGzipUploadContentType("application/gzip; sha256=\"ab12\"");
    EXPECT_TRUE(t.isGzip);
    EXPECT_EQ(t.sha256, "ab12");
}

TEST(GzipUploadContentType, GzipWithoutChecksumHasNoChecksum)
{
    GzipUploadType t = parseGzipUploadContentType("application/gzip");
    EXPECT_TRUE(t.isGzip);
    EXPECT_EQ(t.sha256, "");
}

TEST(GzipUploadContentType, OtherTypesAreNotGzipUploads)
{
    EXPECT_FALSE(parseGzipUploadContentType("application/json").isGzip);
    EXPECT_FALSE(parseGzipUploadContentType("").isGzip);
    EXPECT_FALSE(
        parseGzipUploadContentType("application/gzipped; sha256=ab").isGzip);
}

} // namespace
} // namespace redfish
