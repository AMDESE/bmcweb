// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "bmcweb_config.h"

#include "amd_host_inventory.hpp"
#include "app.hpp"
#include "async_resp.hpp"
#include "dbus_utility.hpp"
#include "error_messages.hpp"
#include "http_request.hpp"
#include "logging.hpp"
#include "query.hpp"
#include "registries/privilege_registry.hpp"
#include "utils/sw_utils.hpp"

#include <openssl/evp.h>
#include <zlib.h>

#include <boost/beast/http/verb.hpp>
#include <boost/url/format.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <type_traits>
#include <variant>
#include <vector>
namespace redfish
{
/**
 * BiosService class supports handle get method for bios.
 */
using BiosAttrMap = std::map<std::string, std::variant<int64_t, std::string>>;
using BiosRegistryRow =
    std::map<std::string, std::variant<int64_t, std::string>>;
using BiosRegistryAttrMap =
    std::map<std::string, BiosRegistryRow>;

inline constexpr std::string_view biosRegistryMetaInnerKey = "__v";

// The BIOS image ships a registry generated at build time; the BMC installs it
// here when the BIOS is updated.
inline constexpr const char* biosRegistryFile =
    "/var/lib/bios-settings-manager/BiosAttributeRegistry.json";

// Returns a discarded value when the file is missing or is not valid JSON.
inline nlohmann::json readBiosRegistryFile(const std::string& path)
{
    std::ifstream file(path);
    if (!file.is_open())
    {
        return nlohmann::json(nlohmann::json::value_t::discarded);
    }
    // bmcweb builds nlohmann::json without stream support (JSON_NO_IO).
    std::string contents((std::istreambuf_iterator<char>(file)),
                         std::istreambuf_iterator<char>());
    return nlohmann::json::parse(contents, nullptr, false);
}

// ---- Gzip upload of the registry -------------------------------------------
// The BIOS image carries the registry gzip-compressed. When the BMC has no copy
// (new board, factory reset) or a different one, the BIOS sends the blob as is.
// The BMC decompresses it, checks the sha256 of the result against the one the
// BIOS sends, and replaces the stored registry only if everything matches.

enum class BiosRegistryStore
{
    Stored,
    BadGzip,
    BadJson,
    BadChecksum,
    WriteFailed,
};

inline constexpr size_t biosRegistryMaxBytes = 64UL * 1024 * 1024;

inline std::string biosRegistryChecksumFile(const std::string& path)
{
    return path + ".sha256";
}

inline std::optional<std::string> gunzipBiosRegistry(std::string_view gz)
{
    z_stream zs{};
    if (inflateInit2(&zs, 15 + 16) != Z_OK) // gzip framing only
    {
        return std::nullopt;
    }
    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(gz.data()));
    zs.avail_in = static_cast<uInt>(gz.size());
    std::string out;
    std::array<char, 65536> chunk{};
    int rc = Z_OK;
    while (rc == Z_OK)
    {
        zs.next_out = reinterpret_cast<Bytef*>(chunk.data());
        zs.avail_out = static_cast<uInt>(chunk.size());
        rc = inflate(&zs, Z_NO_FLUSH);
        out.append(chunk.data(), chunk.size() - zs.avail_out);
        if (out.size() > biosRegistryMaxBytes)
        {
            rc = Z_DATA_ERROR;
        }
    }
    inflateEnd(&zs);
    if (rc != Z_STREAM_END)
    {
        return std::nullopt;
    }
    return out;
}

inline std::string biosRegistrySha256Hex(std::string_view data)
{
    std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), md.data(), &len, EVP_sha256(),
               nullptr);
    std::string hex;
    for (unsigned int i = 0; i < len; i++)
    {
        hex += std::format("{:02x}", md[i]);
    }
    return hex;
}

inline bool biosRegistryWriteFile(const std::string& path,
                                  std::string_view contents)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f.is_open())
    {
        return false;
    }
    f.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    f.flush();
    return f.good();
}

inline BiosRegistryStore storeGzippedBiosRegistry(
    std::string_view gz, std::string_view sha256, const std::string& path)
{
    std::optional<std::string> doc = gunzipBiosRegistry(gz);
    if (!doc)
    {
        return BiosRegistryStore::BadGzip;
    }
    std::string expected(sha256);
    std::ranges::transform(expected, expected.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    std::string actual = biosRegistrySha256Hex(*doc);
    if (expected != actual)
    {
        return BiosRegistryStore::BadChecksum;
    }
    if (!nlohmann::json::parse(*doc, nullptr, false).is_object())
    {
        return BiosRegistryStore::BadJson;
    }
    // Write beside the target and rename, so a reader never sees half a file.
    std::string checksumPath = biosRegistryChecksumFile(path);
    std::string tmp = path + ".tmp";
    std::string checksumTmp = checksumPath + ".tmp";
    std::error_code ec;
    if (!biosRegistryWriteFile(tmp, *doc) ||
        !biosRegistryWriteFile(checksumTmp, actual + "\n"))
    {
        std::filesystem::remove(tmp, ec);
        std::filesystem::remove(checksumTmp, ec);
        return BiosRegistryStore::WriteFailed;
    }
    std::filesystem::rename(tmp, path, ec);
    if (!ec)
    {
        std::filesystem::rename(checksumTmp, checksumPath, ec);
    }
    if (ec)
    {
        std::filesystem::remove(tmp, ec);
        std::filesystem::remove(checksumTmp, ec);
        return BiosRegistryStore::WriteFailed;
    }
    return BiosRegistryStore::Stored;
}

// The sha256 of the stored registry, or "" when there is none. A registry with
// no checksum file has no identity, so the BIOS sends its own copy.
inline std::string storedBiosRegistryIdentity(const std::string& path)
{
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec)
    {
        return "";
    }
    std::ifstream f(biosRegistryChecksumFile(path));
    std::string line;
    if (!f.is_open() || !std::getline(f, line))
    {
        return "";
    }
    line = line.substr(0, line.find_first_of(" \t\r\n"));
    if (line.size() != 64 || !std::ranges::all_of(line, [](unsigned char c) {
            return std::isxdigit(c) != 0;
        }))
    {
        return "";
    }
    return line;
}

// Content-Type of a gzip registry upload: "application/gzip; sha256=<hex>". The
// media type is matched without regard to case; other parameters are skipped.
struct GzipUploadType
{
    bool isGzip = false;
    std::string sha256;
};

inline GzipUploadType parseGzipUploadContentType(std::string_view contentType)
{
    GzipUploadType out;
    size_t semi = contentType.find(';');
    std::string_view media = contentType.substr(0, semi);
    while (!media.empty() && (media.back() == ' ' || media.back() == '\t'))
    {
        media.remove_suffix(1);
    }
    constexpr std::string_view gzip = "application/gzip";
    if (media.size() != gzip.size() ||
        !std::ranges::equal(media, gzip, [](char a, char b) {
            return std::tolower(static_cast<unsigned char>(a)) == b;
        }))
    {
        return out;
    }
    out.isGzip = true;
    while (semi != std::string_view::npos)
    {
        std::string_view rest = contentType.substr(semi + 1);
        size_t next = rest.find(';');
        std::string_view param = rest.substr(0, next);
        semi = next == std::string_view::npos ? next : semi + 1 + next;
        while (!param.empty() &&
               (param.front() == ' ' || param.front() == '\t'))
        {
            param.remove_prefix(1);
        }
        constexpr std::string_view key = "sha256=";
        if (param.starts_with(key))
        {
            param.remove_prefix(key.size());
            if (param.size() >= 2 && param.front() == '"' &&
                param.back() == '"')
            {
                param = param.substr(1, param.size() - 2);
            }
            out.sha256 = std::string(param);
        }
    }
    return out;
}

inline bool clearStoredBiosRegistry(const std::string& path)
{
    std::error_code ec1;
    std::error_code ec2;
    std::filesystem::remove(path, ec1);
    std::filesystem::remove(biosRegistryChecksumFile(path), ec2);
    return !ec1 && !ec2;
}

// The shipped registry can be streamed as is when it is a non-empty regular
// file (the install step has already verified it).
inline bool canStreamBiosRegistryFile(const std::string& path)
{
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec)
    {
        return false;
    }
    return std::filesystem::file_size(path, ec) > 0 && !ec;
}

// Convert json object to key value pair
inline BiosAttrMap JsonToBiosAttributes(const nlohmann::json& j)
{
    BiosAttrMap iMap;
    for (auto& [key, value] : j.items())
    {
        if (value.is_number_integer())
        {
            iMap[key] = value.get<int64_t>(); // Store as int64_t
        }
        else if (value.is_string())
        {
            iMap[key] = value.get<std::string>(); // Store as string
        }
        else
        {
            iMap[key] = std::string(value);
        }
    } // end of for loop

    return iMap;
}

inline bool isBiosRegistryAttributeKey(std::string_view k)
{
    return k.size() >= 6 && k.compare(0, 6, "/Bios/") == 0;
}

inline void putJsonIntoRegistryRow(BiosRegistryRow& row, const std::string& fk,
                                   const nlohmann::json& fv)
{
    if (fv.is_number_integer())
    {
        row[fk] = fv.get<int64_t>();
    }
    else if (fv.is_number_unsigned())
    {
        row[fk] = static_cast<int64_t>(fv.get<uint64_t>());
    }
    else if (fv.is_string())
    {
        row[fk] = fv.get<std::string>();
    }
    else if (fv.is_boolean())
    {
        row[fk] = fv.get<bool>() ? int64_t{1} : int64_t{0};
    }
    else if (!fv.is_null())
    {
        row[fk] = fv.dump();
    }
}

inline BiosRegistryAttrMap JsonToBiosRegistryPutAttributes(const nlohmann::json& j)
{
    BiosRegistryAttrMap out;
    if (j.contains("RegistryEntries"))
    {
        if (!j["RegistryEntries"].is_object())
        {
            return {};
        }
        const nlohmann::json& re = j["RegistryEntries"];

        for (const auto& [key, value] : j.items())
        {
            if (key == "RegistryEntries")
            {
                continue;
            }
            BiosRegistryRow meta;
            if (value.is_string())
            {
                meta[std::string{biosRegistryMetaInnerKey}] =
                    value.get<std::string>();
            }
            else if (value.is_number_integer())
            {
                meta[std::string{biosRegistryMetaInnerKey}] =
                    value.get<int64_t>();
            }
            else if (value.is_number_unsigned())
            {
                meta[std::string{biosRegistryMetaInnerKey}] =
                    static_cast<int64_t>(value.get<uint64_t>());
            }
            else if (value.is_boolean())
            {
                meta[std::string{biosRegistryMetaInnerKey}] =
                    value.get<bool>() ? int64_t{1} : int64_t{0};
            }
            else if (!value.is_null())
            {
                meta[std::string{biosRegistryMetaInnerKey}] = value.dump();
            }
            else
            {
                continue;
            }
            out[key] = std::move(meta);
        }

        if (!re.contains("Attributes") || !re["Attributes"].is_array())
        {
            const bool hasAttributes = re.contains("Attributes");
            BMCWEB_LOG_ERROR(
                "JsonToBiosRegistryPutAttributes: RegistryEntries.Attributes "
                "missing or not a JSON array (has_Attributes={}, is_array={}); "
                "returning metadata only",
                hasAttributes,
                hasAttributes && re["Attributes"].is_array());
            return out;
        }
        for (const auto& el : re["Attributes"])
        {
            if (!el.is_object() || !el.contains("AttributeName"))
            {
                continue;
            }
            const std::string name = el["AttributeName"].get<std::string>();
            BiosRegistryRow row;
            for (const auto& [fk, fv] : el.items())
            {
                putJsonIntoRegistryRow(row, fk, fv);
            }
            out[name] = std::move(row);
        }
        return out;
    }

    if (j.contains("Attributes") && j["Attributes"].is_object())
    {
        return {};
    }

    return {};
}

/**
 * @brief  Check for allowed IP Addresses for usbvNic interface
 *
 **/
inline bool isAllowedIpAddress(const crow::Request& req)
{
    const std::string ipStr = req.ipAddress.to_string();

    constexpr std::string_view usbVnic1 = "::ffff:192.168.31.1";
    constexpr std::string_view usbVnic2 = "::ffff:192.168.31.2";

    if (ipStr == usbVnic1 || ipStr == usbVnic2)
    {
        BMCWEB_LOG_WARNING(
                "Reject request from usbvNIC");
        return false;
    }

    return true;
}

/**
 * @brief  Host whose CBS a BIOS GET reads.
 *
 * Explicit ?HostNumber, then the source vNIC, then host0 in 1P/2P. In 2x1P
 * a LAN GET without ?HostNumber (web UI Firmware, Overview and Policies
 * pages) has no host0 to read, so it reads host1 (P0) instead of failing:
 * /Bios also carries the BIOS ActiveSoftwareImage, which those pages need.
 * Writes keep the strict resolveReadHost() check.
 **/
inline uint8_t biosReadHost(const crow::Request& req)
{
    redfish::amd_hpar::HostResolution res =
        redfish::amd_hpar::resolveHost(req);
    if (res.ambiguous)
    {
        return 1;
    }
    return res.hostNumber;
}

/**
 * @brief  Retrieves all CBS attributes data over DBus function
 *
 **/
inline void handleBiosServiceGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        // Option currently returns no systems.  TBD
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    asyncResp->res.jsonValue["@odata.id"] = std::format(
        "/redfish/v1/Systems/{}/Bios", BMCWEB_REDFISH_SYSTEM_URI_NAME);
    asyncResp->res.jsonValue["@odata.type"] = "#Bios.v1_1_0.Bios";
    asyncResp->res.jsonValue["@Redfish.Settings"] = {
        {"@odata.type", "#Settings.v1_3_3.Settings"}};
    asyncResp->res.jsonValue["@Redfish.Settings"]["SettingsObject"] = {
        {"@odata.id", "/redfish/v1/Systems/system/Bios/SD"}};
    asyncResp->res.jsonValue["Name"] = "BIOS Configuration";
    asyncResp->res.jsonValue["AttributeRegistry"] = "BiosAttributeRegistry";
    asyncResp->res.jsonValue["Description"] = "BIOS Configuration Service";
    asyncResp->res.jsonValue["Id"] = "BIOS";
    asyncResp->res.jsonValue["Actions"]["#Bios.ResetBios"]["target"] =
        boost::urls::format(
            "/redfish/v1/Systems/{}/Bios/Actions/Bios.ResetBios",
            BMCWEB_REDFISH_SYSTEM_URI_NAME);

    if (isAllowedIpAddress(req))
    {
        // Get the ActiveSoftwareImage and SoftwareImages
        sw_util::populateSoftwareInformation(asyncResp, sw_util::biosPurpose, "",
                                          true);
    }

    asyncResp->res.jsonValue["Attributes"] = nlohmann::json::object();

    // AMD HPAR (2x1P): read the resolved host's CBS. host0 is unchanged for
    // 1P/2P.
    uint8_t hostNumber = biosReadHost(req);
    std::string pcieSvc = redfish::amd_hpar::pcieDataService(hostNumber);
    std::string pcieObj = redfish::amd_hpar::pcieDataObject(hostNumber);

    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec, BiosAttrMap& newtable) {
            if (ec)
            {
                BMCWEB_LOG_ERROR(
                    "GET - GetBiosAttribute D-Bus responses error: {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }

            nlohmann::json jsonObject;
            for (const auto& [key, value] : newtable)
            {
                std::visit([&jsonObject,
                            &key](const auto& val) { jsonObject[key] = val; },
                           value);
            }
            if (!jsonObject.is_null())
            {
                asyncResp->res.jsonValue["Attributes"] = jsonObject;
            }
            messages::success(asyncResp->res);
            return;
        },
        pcieSvc, pcieObj,
        "xyz.openbmc_project.PCIe.PcieData", "GetBiosAttribute");
}

inline void setPendingAttributes(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const BiosAttrMap& patchMap, uint8_t hostNumber = 0)
{
    // AMD HPAR (2x1P): route to the per-host iodevices-inventory instance.
    std::string pcieSvc = redfish::amd_hpar::pcieDataService(hostNumber);
    std::string pcieObj = redfish::amd_hpar::pcieDataObject(hostNumber);
    // now do the get the persistent value
    crow::connections::systemBus->async_method_call(
        [asyncResp, patchMap, pcieSvc, pcieObj](
            const boost::system::error_code ec,
            BiosAttrMap& PendingAttrData) {
            if (ec)
            {
                BMCWEB_LOG_ERROR(
                    "setPendingAttributes - patch Get D-Bus responses error: {}",
                    ec);
                messages::internalError(asyncResp->res);
                return;
            }

            for (const auto& [key, value] : patchMap)
            {
                // This will insert the key if it doesn't exist,
                // or update the value if it does.
                PendingAttrData[key] = value;
            }

            // make dbus call transfer the data
            crow::connections::systemBus->async_method_call(
                [asyncResp](const boost::system::error_code ec1) {
                    if (ec1)
                    {
                        BMCWEB_LOG_ERROR(
                            "setPendingAttributes - D-Bus responses error: {}",
                            ec1);
                        messages::internalError(asyncResp->res);
                        return;
                    }
                    BMCWEB_LOG_DEBUG("setPendingAttributes -  Dbus call pass ");
                    messages::success(asyncResp->res);
                    return;
                },
                pcieSvc, pcieObj,
                "xyz.openbmc_project.PCIe.PcieData", "SetPendingAttribute",
                PendingAttrData);
        },
        pcieSvc, pcieObj,
        "xyz.openbmc_project.PCIe.PcieData", "GetPendingAttribute");
}

/**
 * @brief Persist all CBS attributes data over DBus function
 *
 **/
inline void setBiosAttributes(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const BiosAttrMap& table, uint8_t hostNumber = 0)
{
    // AMD HPAR (2x1P): route to the per-host iodevices-inventory instance.
    std::string pcieSvc = redfish::amd_hpar::pcieDataService(hostNumber);
    std::string pcieObj = redfish::amd_hpar::pcieDataObject(hostNumber);
    // make dbus call transfer the data
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("SetBiosAttribute D-Bus responses error: {}",
                                 ec);
                messages::internalError(asyncResp->res);
                return;
            }
            messages::success(asyncResp->res);
            asyncResp->res.jsonValue["status"] = "ok";
            return;
        },
        pcieSvc, pcieObj,
        "xyz.openbmc_project.PCIe.PcieData", "SetBiosAttribute", table);
}

inline void setBiosRegistryAttributes(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const BiosRegistryAttrMap& table, uint8_t hostNumber = 0)
{
    // AMD HPAR (2x1P): route to the per-host iodevices-inventory instance.
    std::string pcieSvc = redfish::amd_hpar::pcieDataService(hostNumber);
    std::string pcieObj = redfish::amd_hpar::pcieDataObject(hostNumber);
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec) {
            if (ec)
            {
                BMCWEB_LOG_ERROR(
                    "SetBiosRegistryAttribute D-Bus responses error: {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }
            messages::success(asyncResp->res);
            asyncResp->res.jsonValue["status"] = "ok";
        },
        pcieSvc, pcieObj,
        "xyz.openbmc_project.PCIe.PcieData", "SetBiosRegistryAttribute",
        table);
}

/**
 * @brief Serve Patch request on CBS attributes data over DBus
 *
 **/
inline void handleBiosServicePatch(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    // validation -check if any CBS is available to do patch
    nlohmann::json bJsonPatchObject =
        nlohmann::json::parse(req.body(), nullptr, false);
    if (!bJsonPatchObject.contains("Attributes"))
    {
        asyncResp->res.jsonValue["message"] = "Not valid input";
        asyncResp->res.jsonValue["status"] = "error";
        return;
    }
    // validation -user should select atleast one cbs attributes for
    // modification
    BiosAttrMap patchMap = JsonToBiosAttributes(bJsonPatchObject["Attributes"]);
    if (patchMap.size() == 0)
    {
        asyncResp->res.jsonValue["message"] = "Not valid input";
        asyncResp->res.jsonValue["status"] = "error";
        return;
    }

    // AMD HPAR (2x1P): resolve host (explicit ?HostNumber -> vNIC -> host0).
    uint8_t hostNumber = 0;
    if (!redfish::amd_hpar::resolveReadHost(req, asyncResp, hostNumber))
    {
        return;
    }
    std::string pcieSvc = redfish::amd_hpar::pcieDataService(hostNumber);
    std::string pcieObj = redfish::amd_hpar::pcieDataObject(hostNumber);

    // now do the get the persistent value
    crow::connections::systemBus->async_method_call(
        [asyncResp, patchMap, hostNumber](const boost::system::error_code ec,
                                          BiosAttrMap& allData) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG(
                    "PATCH - GetBiosAttribute D-Bus responses error: {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }
            // first get all cbs data
            if (allData.size() == 0)
            {
                asyncResp->res.jsonValue["message"] = "No CBS data to patch";
                asyncResp->res.jsonValue["status"] = "error";
                return;
            }
            bool status = true;
            // validation - Iterate through all keys from patchMap
            // and check if key present or not in original cbs data
            for (const auto& [key, value] : patchMap)
            {
                // If key exists in allData, update it
                if (allData.find(key) != allData.end())
                {
                    allData[key] = value;
                }
                else
                {
                    status = false;
                }
            }
            if (status)
            {
                // setBiosAttributes(asyncResp, allData);
                setPendingAttributes(asyncResp, patchMap, hostNumber);
                messages::success(asyncResp->res);
                asyncResp->res.jsonValue["status"] = "ok";
            }
            else
            {
                asyncResp->res.jsonValue["message"] = "Invalid Key to patch";
                asyncResp->res.jsonValue["status"] = "error";
            }
        },
        pcieSvc, pcieObj,
        "xyz.openbmc_project.PCIe.PcieData", "GetBiosAttribute");
}

/**
 * @brief Serve POST request on CBS attributes data over DBus
 *
 **/
inline void handleBiosServicePost(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }

    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        // Option currently returns no systems.  TBD
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }

    nlohmann::json biosPostJsonObject =
        nlohmann::json::parse(req.body(), nullptr, false);
    if (!biosPostJsonObject.contains("Attributes"))
    {
        asyncResp->res.jsonValue["message"] = "Not valid input";
        return;
    }

    // call function with Param in
    BiosAttrMap table = JsonToBiosAttributes(biosPostJsonObject["Attributes"]);
    // AMD HPAR (2x1P): BIOS-only write; route by vNIC (explicit ?HostNumber
    // override allowed), host0 for 1P/2P.
    uint8_t hostNumber = redfish::amd_hpar::hostNumberFromReq(req);
    // make dbus call transfer the data
    setBiosAttributes(asyncResp, table, hostNumber);
}

/**
 * @brief Serve PUT request on CBS attributes data over DBus
 *
 **/
inline void handleBiosServicePut(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }

    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        // Option currently returns no systems.  TBD
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }

    nlohmann::json biosPostJsonObject =
        nlohmann::json::parse(req.body(), nullptr, false);
    if (!biosPostJsonObject.contains("Attributes"))
    {
        asyncResp->res.jsonValue["message"] = "Not valid input";
        return;
    }

    // call function with Param in
    BiosAttrMap table = JsonToBiosAttributes(biosPostJsonObject["Attributes"]);
    // AMD HPAR (2x1P): BIOS-only write; route by vNIC (explicit ?HostNumber
    // override allowed), host0 for 1P/2P.
    uint8_t hostNumber = redfish::amd_hpar::hostNumberFromReq(req);
    // make dbus call transfer the data
    setBiosAttributes(asyncResp, table, hostNumber);
}

inline void requestRoutesBiosService(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios/")
        .privileges(redfish::privileges::getBios)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleBiosServiceGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios")
        .privileges(redfish::privileges::patchBios)
        .methods(boost::beast::http::verb::patch)(
            std::bind_front(handleBiosServicePatch, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios")
        .privileges(redfish::privileges::postBios)
        .methods(boost::beast::http::verb::post)(
            std::bind_front(handleBiosServicePost, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios")
        .privileges(redfish::privileges::putBios)
        .methods(boost::beast::http::verb::put)(
            std::bind_front(handleBiosServicePut, std::ref(app)));
}

/**
 * BiosReset class supports handle POST method for Reset bios.
 * The class retrieves and sends data directly to D-Bus.
 *
 * Function handles POST method request.
 * Analyzes POST body message before sends Reset request data to D-Bus.
 */
inline void handleBiosResetPost(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        // Option currently returns no systems.  TBD
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }

    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }

    // AMD HPAR (2x1P): resolve host for the clear-CMOS target. Precedence:
    // explicit ?HostNumber (back-compat) -> source vNIC (BIOS, no URI change)
    // -> host0 (1P/2P unchanged).
    uint8_t hostNumber = redfish::amd_hpar::hostNumberFromReq(req);

    crow::connections::systemBus->async_method_call(
        [asyncResp, hostNumber](const boost::system::error_code& ec) {
            if (ec)
            {
                std::string cmd =
                    std::format("/sbin/amd-clear-cmos.sh Y {} &", hostNumber);
                int systemRet = system(cmd.c_str());
                if (systemRet == -1)
                {
                    BMCWEB_LOG_ERROR("Failed to clear CMOS");
                    messages::internalError(asyncResp->res);
                }
                return;
            }
        },
        "org.open_power.Software.Host.Updater", "/xyz/openbmc_project/software",
        "xyz.openbmc_project.Common.FactoryReset", "Reset");
}

inline void requestRoutesBiosReset(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios/Actions/Bios.ResetBios/")
        .privileges(redfish::privileges::postBios)
        .methods(boost::beast::http::verb::post)(
            std::bind_front(handleBiosResetPost, std::ref(app)));
}

/**
 *  BiosSettingsGet method to support settings for pending cbs
 */
inline void handleBiosSettingsGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        // Option currently returns no systems.  TBD
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    asyncResp->res.jsonValue["@odata.id"] = std::format(
        "/redfish/v1/Systems/{}/Bios/SD", BMCWEB_REDFISH_SYSTEM_URI_NAME);
    asyncResp->res.jsonValue["@odata.type"] = "#Bios.v1_1_0.Bios";
    asyncResp->res.jsonValue["Id"] = "BIOS";
    asyncResp->res.jsonValue["Name"] = "BIOS Configuration";
    asyncResp->res.jsonValue["Attributes"] = nlohmann::json::object();

    // AMD HPAR (2x1P): resolve host (see biosReadHost).
    uint8_t hostNumber = biosReadHost(req);
    std::string pcieSvc = redfish::amd_hpar::pcieDataService(hostNumber);
    std::string pcieObj = redfish::amd_hpar::pcieDataObject(hostNumber);

    // now do the get the persistent value
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec,
                    BiosAttrMap& PendingAttrData) {
            if (ec)
            {
                BMCWEB_LOG_ERROR(
                    "GetPendingAttributes - patch Get D-Bus responses error: {}",
                    ec);
                messages::internalError(asyncResp->res);
                return;
            }

            nlohmann::json jsonObject;
            for (const auto& [key, value] : PendingAttrData)
            {
                std::visit([&jsonObject,
                            &key](const auto& val) { jsonObject[key] = val; },
                           value);
            }
            if (!jsonObject.is_null())
            {
                asyncResp->res.jsonValue["Attributes"] = jsonObject;
            }
            messages::success(asyncResp->res);
            return;
        },
        pcieSvc, pcieObj,
        "xyz.openbmc_project.PCIe.PcieData", "GetPendingAttribute");

    return;
}

inline void requestRoutesBiosSettings(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios/SD")
        .privileges(redfish::privileges::getBios)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleBiosSettingsGet, std::ref(app)));
}

inline void handleBiosAttributeRegistryGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }

    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem", systemName);
        return;
    }

    // Stream the shipped registry as is (no parsing, hashing or
    // re-serializing) when the request has no query options. Requests with
    // options, such as $select, take the path below.
    if (req.url().params().empty() &&
        canStreamBiosRegistryFile(biosRegistryFile) &&
        asyncResp->res.openFile(biosRegistryFile) == crow::OpenCode::Success)
    {
        asyncResp->res.addHeader(boost::beast::http::field::content_type,
                                 "application/json");
        return;
    }

    // Prefer the registry shipped with the BIOS image.
    nlohmann::json shipped = readBiosRegistryFile(biosRegistryFile);
    if (shipped.is_object())
    {
        asyncResp->res.jsonValue = std::move(shipped);
        asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
            "/redfish/v1/Systems/{}/Bios/BiosAttributeRegistry", systemName);
        return;
    }

    // AMD HPAR (2x1P): resolve host (see biosReadHost).
    uint8_t hostNumber = biosReadHost(req);
    std::string pcieSvc = redfish::amd_hpar::pcieDataService(hostNumber);
    std::string pcieObj = redfish::amd_hpar::pcieDataObject(hostNumber);

    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec,
                    BiosRegistryAttrMap& registryTable) {
            if (ec)
            {
                BMCWEB_LOG_ERROR(
                    "GET - GetBiosRegistryAttribute D-Bus responses error: {}",
                    ec);
                messages::internalError(asyncResp->res);
                return;
            }

            nlohmann::ordered_json orderedRes;
            orderedRes["@odata.type"] =
                "#AttributeRegistry.v1_3_6.AttributeRegistry";
            orderedRes["Id"] = "BiosAttributeRegistry";
            orderedRes["Name"] = "BIOS Attribute Registry";
            orderedRes["Language"] = "en";
            orderedRes["OwningEntity"] = "BIOS";
            orderedRes["RegistryVersion"] = "1.4.0";
            orderedRes["RegistryPrefix"] = "BiosAttributeRegistry";
            orderedRes["AttributeRegistry"] = nlohmann::json::object();

            for (const auto& [key, row] : registryTable)
            {
                if (isBiosRegistryAttributeKey(key))
                {
                    continue;
                }
                if (!key.empty() && key[0] == '_' && key.size() > 1 &&
                    key[1] == '_')
                {
                    continue;
                }
                auto mit = row.find(std::string{biosRegistryMetaInnerKey});
                if (mit != row.end())
                {
                    std::visit(
                        [&orderedRes, &key](const auto& val) {
                            orderedRes[key] = val;
                        },
                        mit->second);
                }
                else if (row.size() == 1)
                {
                    std::visit(
                        [&orderedRes, &key](const auto& val) {
                            orderedRes[key] = val;
                        },
                        row.begin()->second);
                }
            }

            // A stored empty Id must not replace the registry Id
            if (orderedRes["Id"] == "")
            {
                orderedRes["Id"] = "BiosAttributeRegistry";
            }

            nlohmann::json::array_t attributes;
            attributes.reserve(registryTable.size());
            for (const auto& [key, row] : registryTable)
            {
                if (!isBiosRegistryAttributeKey(key))
                {
                    continue;
                }
                nlohmann::json attr = nlohmann::json::object();
                for (const auto& [fk, fv] : row)
                {
                    if (const auto* pi = std::get_if<int64_t>(&fv))
                    {
                        if (fk == "ReadOnly" || fk == "ResetRequired")
                        {
                            attr[fk] = (*pi != 0);
                        }
                        else
                        {
                            attr[fk] = *pi;
                        }
                    }
                    else if (const auto* ps = std::get_if<std::string>(&fv))
                    {
                        attr[fk] = *ps;
                    }
                }
                attributes.push_back(std::move(attr));
            }
            orderedRes["RegistryEntries"]["Attributes"] = std::move(attributes);

            asyncResp->res.jsonValue = orderedRes;
            messages::success(asyncResp->res);
        },
        pcieSvc, pcieObj,
        "xyz.openbmc_project.PCIe.PcieData", "GetBiosRegistryAttribute");
}

inline void handleBiosAttributeRegistryPut(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }

    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem", systemName);
        return;
    }

    GzipUploadType gzipUpload =
        parseGzipUploadContentType(req.getHeaderValue("Content-Type"));
    if (gzipUpload.isGzip)
    {
        BiosRegistryStore stored = storeGzippedBiosRegistry(
            req.body(), gzipUpload.sha256, biosRegistryFile);
        if (stored == BiosRegistryStore::Stored)
        {
            asyncResp->res.jsonValue["status"] = "stored";
            return;
        }
        asyncResp->res.result(
            stored == BiosRegistryStore::WriteFailed
                ? boost::beast::http::status::internal_server_error
                : boost::beast::http::status::bad_request);
        asyncResp->res.jsonValue["status"] = "error";
        asyncResp->res.jsonValue["message"] =
            stored == BiosRegistryStore::BadGzip ? "Body is not valid gzip"
            : stored == BiosRegistryStore::BadChecksum
                ? "sha256 of the decompressed registry does not match"
            : stored == BiosRegistryStore::BadJson
                ? "Decompressed registry is not a JSON object"
                : "Could not store the registry";
        return;
    }

    nlohmann::json body =
        nlohmann::json::parse(req.body(), nullptr, false);
    if (body.is_discarded())
    {
        messages::malformedJSON(asyncResp->res);
        return;
    }

    BiosRegistryAttrMap table = JsonToBiosRegistryPutAttributes(body);
    if (table.empty())
    {
        asyncResp->res.jsonValue["message"] = "Not valid input";
        asyncResp->res.jsonValue["status"] = "error";
	 BMCWEB_LOG_ERROR("JSON TO BIOS REGISTRY FAILED");
        return;
    }

    // AMD HPAR (2x1P): BIOS-only write; route by vNIC (explicit ?HostNumber
    // override allowed), host0 for 1P/2P.
    uint8_t hostNumber = redfish::amd_hpar::hostNumberFromReq(req);
    setBiosRegistryAttributes(asyncResp, table, hostNumber);
}

// Drops the stored registry (and its identity); the BIOS sends its copy at the
// next boot. Used to force a refresh.
inline void handleBiosAttributeRegistryDelete(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    if (!clearStoredBiosRegistry(biosRegistryFile))
    {
        messages::internalError(asyncResp->res);
        return;
    }
    asyncResp->res.result(boost::beast::http::status::no_content);
}

// The sha256 of the registry the BMC holds ("" when it holds none). The BIOS
// reads this at boot and sends its own copy only when it differs. Small on
// purpose: the registry itself is megabytes.
inline void handleBiosAttributeRegistryIdentityGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    asyncResp->res.jsonValue["Sha256"] =
        storedBiosRegistryIdentity(biosRegistryFile);
}

inline void requestRoutesBiosAttributeRegistry(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios/BiosAttributeRegistry")
        .privileges(redfish::privileges::getBios)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleBiosAttributeRegistryGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios/BiosAttributeRegistry")
        .privileges(redfish::privileges::putAttributeRegistry)
        .methods(boost::beast::http::verb::put)(
            std::bind_front(handleBiosAttributeRegistryPut, std::ref(app)));

    BMCWEB_ROUTE(
        app, "/redfish/v1/Systems/<str>/Bios/BiosAttributeRegistry/Identity")
        .privileges(redfish::privileges::getBios)
        .methods(boost::beast::http::verb::get)(std::bind_front(
            handleBiosAttributeRegistryIdentityGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/Bios/BiosAttributeRegistry")
        .privileges(redfish::privileges::putAttributeRegistry)
        .methods(boost::beast::http::verb::delete_)(
            std::bind_front(handleBiosAttributeRegistryDelete, std::ref(app)));
}

inline void handleBiosAttributeRegistryMetadataGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    asyncResp->res.jsonValue["@odata.type"] = "#MessageRegistryFile.v1_1_0.MessageRegistryFile";
    asyncResp->res.jsonValue["@odata.id"] = "/redfish/v1/Registries/BiosAttributeRegistry";
    asyncResp->res.jsonValue["Id"] = "BiosAttributeRegistry";
    asyncResp->res.jsonValue["Name"] = "BIOS Attribute Registry File";
    asyncResp->res.jsonValue["Description"] = "BIOS Attribute Registry File Location";
    asyncResp->res.jsonValue["Registry"] = "BiosAttributeRegistry.1.4.0";
    asyncResp->res.jsonValue["Languages"] = {"en"};
    asyncResp->res.jsonValue["Languages@odata.count"] = 1;

    nlohmann::json::array_t location;
    nlohmann::json::object_t obj;
    obj["Language"] = "en";
    obj["Uri"] = boost::urls::format("/redfish/v1/Systems/{}/Bios/BiosAttributeRegistry",
                     BMCWEB_REDFISH_SYSTEM_URI_NAME);
    location.emplace_back(std::move(obj));
    asyncResp->res.jsonValue["Location"] = std::move(location);
    asyncResp->res.jsonValue["Location@odata.count"] = 1;
}

} // namespace redfish
