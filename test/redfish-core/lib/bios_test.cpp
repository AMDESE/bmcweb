#include "bios.hpp"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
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

} // namespace
} // namespace redfish
