// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace redfish
{
namespace boot_options
{

/**
 * @brief The DMTF BootSource enumeration, which BootOption.Alias uses
 * (ComputerSystem schema; UefiHttp since v1_1_0).
 */
inline constexpr std::array<std::string_view, 16> bootSources = {
    "None",     "Pxe",         "Floppy",       "Cd",
    "Usb",      "Hdd",         "BiosSetup",    "Utilities",
    "Diags",    "UefiShell",   "UefiTarget",   "SDCard",
    "UefiHttp", "RemoteDrive", "UefiBootNext", "Recovery"};

/**
 * @brief One DMTF BootOption (schema v1_0_4 properties the BIOS and clients
 * use).
 *
 * The BootOptionReference is the resource id and the value that
 * ComputerSystem Boot.BootOrder lists.
 */
struct BootOptionRecord
{
    std::string reference;
    std::optional<std::string> displayName;
    std::optional<std::string> uefiDevicePath;
    std::optional<std::string> alias;
    std::optional<bool> enabled;
};

/**
 * @brief For UEFI systems the DMTF BootOptionReference shall match the UEFI
 * boot option variable name: Boot followed by four hexadecimal digits.
 */
inline bool isValidReference(std::string_view reference)
{
    constexpr std::string_view prefix = "Boot";
    if (reference.size() != prefix.size() + 4 || !reference.starts_with(prefix))
    {
        return false;
    }
    return std::ranges::all_of(
        reference.substr(prefix.size()),
        [](unsigned char c) { return std::isxdigit(c) != 0; });
}

inline bool isValidAlias(std::string_view alias)
{
    return std::ranges::find(bootSources, alias) != bootSources.end();
}

/**
 * @brief Why a request body was refused; maps onto the Redfish messages
 * malformedJSON, propertyUnknown, propertyValueTypeError and
 * propertyValueIncorrect.
 */
struct BodyError
{
    enum class Kind
    {
        NotAnObject,
        PropertyUnknown,
        PropertyTypeError,
        PropertyValueIncorrect,
    };
    Kind kind = Kind::NotAnObject;
    std::string property;
    nlohmann::json value;
};

inline std::optional<BodyError> assignString(const std::string& key,
                                             const nlohmann::json& value,
                                             std::optional<std::string>& out)
{
    if (value.is_null())
    {
        out.reset();
        return std::nullopt;
    }
    if (!value.is_string())
    {
        return BodyError{BodyError::Kind::PropertyTypeError, key, value};
    }
    out = value.get<std::string>();
    return std::nullopt;
}

/**
 * @brief Apply the properties of a create, replace or update body to record.
 *
 * Read-only and informational members (the @ annotations, Id, Name,
 * Description, RelatedItem, Links, Oem) are accepted and ignored so a client
 * can send back what it read. BootOptionReference may be set on create only
 * (referenceMayChange); on update it must match the record. A null clears an
 * optional property.
 *
 * @return nullopt on success, otherwise the first problem found.
 */
inline std::optional<BodyError> applyBootOptionBody(const nlohmann::json& body,
                                                    BootOptionRecord& record,
                                                    bool referenceMayChange)
{
    if (!body.is_object())
    {
        return BodyError{BodyError::Kind::NotAnObject, "", body};
    }
    for (auto it = body.begin(); it != body.end(); ++it)
    {
        const std::string& key = it.key();
        const nlohmann::json& value = it.value();
        if (key.starts_with('@') || key == "Id" || key == "Name" ||
            key == "Description" || key == "RelatedItem" || key == "Links" ||
            key == "Oem")
        {
            continue;
        }
        if (key == "BootOptionReference")
        {
            if (!value.is_string())
            {
                return BodyError{BodyError::Kind::PropertyTypeError, key,
                                 value};
            }
            const std::string reference = value.get<std::string>();
            if (!isValidReference(reference) ||
                (!referenceMayChange && reference != record.reference))
            {
                return BodyError{BodyError::Kind::PropertyValueIncorrect, key,
                                 value};
            }
            record.reference = reference;
        }
        else if (key == "DisplayName")
        {
            if (auto error = assignString(key, value, record.displayName))
            {
                return error;
            }
        }
        else if (key == "UefiDevicePath")
        {
            if (auto error = assignString(key, value, record.uefiDevicePath))
            {
                return error;
            }
        }
        else if (key == "Alias")
        {
            if (auto error = assignString(key, value, record.alias))
            {
                return error;
            }
            if (record.alias && !isValidAlias(*record.alias))
            {
                return BodyError{BodyError::Kind::PropertyValueIncorrect, key,
                                 value};
            }
        }
        else if (key == "BootOptionEnabled")
        {
            if (value.is_null())
            {
                record.enabled.reset();
            }
            else if (value.is_boolean())
            {
                record.enabled = value.get<bool>();
            }
            else
            {
                return BodyError{BodyError::Kind::PropertyTypeError, key,
                                 value};
            }
        }
        else
        {
            return BodyError{BodyError::Kind::PropertyUnknown, key, value};
        }
    }
    return std::nullopt;
}

/**
 * @brief The BootOption resource as a client reads it.
 */
inline nlohmann::json toJson(const BootOptionRecord& record,
                             std::string_view systemName)
{
    nlohmann::json json;
    json["@odata.id"] = std::format("/redfish/v1/Systems/{}/BootOptions/{}",
                                    systemName, record.reference);
    json["@odata.type"] = "#BootOption.v1_0_4.BootOption";
    json["Id"] = record.reference;
    json["Name"] = record.displayName.value_or(record.reference);
    json["BootOptionReference"] = record.reference;
    if (record.displayName)
    {
        json["DisplayName"] = *record.displayName;
    }
    if (record.uefiDevicePath)
    {
        json["UefiDevicePath"] = *record.uefiDevicePath;
    }
    if (record.alias)
    {
        json["Alias"] = *record.alias;
    }
    if (record.enabled)
    {
        json["BootOptionEnabled"] = *record.enabled;
    }
    return json;
}

inline nlohmann::json collectionToJson(
    const std::vector<BootOptionRecord>& records, std::string_view systemName)
{
    nlohmann::json json;
    json["@odata.id"] =
        std::format("/redfish/v1/Systems/{}/BootOptions", systemName);
    json["@odata.type"] = "#BootOptionCollection.BootOptionCollection";
    json["Name"] = "Boot Option Collection";
    nlohmann::json::array_t members;
    for (const BootOptionRecord& record : records)
    {
        nlohmann::json& member = members.emplace_back();
        member["@odata.id"] =
            std::format("/redfish/v1/Systems/{}/BootOptions/{}", systemName,
                        record.reference);
    }
    json["Members@odata.count"] = members.size();
    json["Members"] = std::move(members);
    return json;
}

/**
 * @brief Check a Boot.BootOrder value: every entry is a valid
 * BootOptionReference and none repeats.
 *
 * @return the first offending entry, or nullopt when the order is acceptable.
 */
inline std::optional<std::string> validateBootOrder(
    const std::vector<std::string>& order)
{
    for (size_t i = 0; i < order.size(); i++)
    {
        if (!isValidReference(order[i]) ||
            std::ranges::find(
                order.begin(), order.begin() + static_cast<std::ptrdiff_t>(i),
                order[i]) != order.begin() + static_cast<std::ptrdiff_t>(i))
        {
            return order[i];
        }
    }
    return std::nullopt;
}

/**
 * @brief The boot options and boot order the BIOS publishes to the BMC.
 *
 * In-memory store: the BIOS republishes its boot options at every boot. A D-Bus
 * backed store replaces this class; the parsing, validation and JSON shaping
 * above do not depend on where the data lives.
 */
class BootOptionStore
{
  public:
    std::vector<BootOptionRecord> list() const
    {
        std::vector<BootOptionRecord> out;
        out.reserve(options.size());
        for (const auto& entry : options)
        {
            out.push_back(entry.second);
        }
        return out;
    }

    std::optional<BootOptionRecord> find(std::string_view reference) const
    {
        auto it = options.find(std::string(reference));
        if (it == options.end())
        {
            return std::nullopt;
        }
        return it->second;
    }

    /** Insert or replace; true when the option is new. */
    bool put(const BootOptionRecord& record)
    {
        return options.insert_or_assign(record.reference, record).second;
    }

    /** Remove an option and its entry in the boot order; false if unknown. */
    bool erase(std::string_view reference)
    {
        const std::string key(reference);
        if (options.erase(key) == 0)
        {
            return false;
        }
        std::erase(order, key);
        return true;
    }

    const std::vector<std::string>& bootOrder() const
    {
        return order;
    }

    void setBootOrder(std::vector<std::string> newOrder)
    {
        order = std::move(newOrder);
    }

    /** Boot.BootNext: one-time next boot option reference, empty = none. */
    const std::string& getBootNext() const
    {
        return bootNext;
    }

    void setBootNext(std::string reference)
    {
        bootNext = std::move(reference);
    }

    /** Boot.UefiTargetBootSourceOverride: UEFI device path text, empty = none.
     */
    const std::string& getUefiTarget() const
    {
        return uefiTarget;
    }

    void setUefiTarget(std::string path)
    {
        uefiTarget = std::move(path);
    }

    static BootOptionStore& instance()
    {
        static BootOptionStore store;
        return store;
    }

  private:
    std::map<std::string, BootOptionRecord> options;
    std::vector<std::string> order;
    std::string bootNext;
    std::string uefiTarget;
};

/**
 * @brief Check a Boot.BootNext value: empty (clear) or a well-formed
 * BootOptionReference. Existence is not required: the BIOS sends its system
 * properties before it publishes the boot options.
 *
 * @return nullopt when acceptable, otherwise the offending value.
 */
inline std::optional<std::string> validateBootNext(const std::string& value)
{
    if (value.empty() || isValidReference(value))
    {
        return std::nullopt;
    }
    return value;
}

/**
 * @brief DMTF BootSource value "UefiBootNext": boot the option named in
 * Boot.BootNext. It is only offered, and only accepted as a
 * BootSourceOverrideTarget, while a BootNext is pending.
 */
inline constexpr std::string_view uefiBootNextTarget = "UefiBootNext";

inline bool uefiBootNextPending(const std::string& bootNext)
{
    return !bootNext.empty();
}

enum class UefiBootNextCheck
{
    Ok,
    NoBootNext,
    EnabledNotOnce,
};

/**
 * @brief The BootNext a request will leave in effect: the value sent in the
 * same request when there is one, otherwise the stored value.
 */
inline std::string effectiveBootNext(
    const std::optional<std::string>& requested, const std::string& stored)
{
    return requested ? *requested : stored;
}

/**
 * @brief Validate BootSourceOverrideTarget=UefiBootNext. BootNext is a
 * one-time boot, so the override needs a pending BootNext and must not ask
 * for anything but Once (or leave BootSourceOverrideEnabled out).
 */
inline UefiBootNextCheck checkUefiBootNextTarget(
    const std::string& bootNext, const std::optional<std::string>& enabled)
{
    if (!uefiBootNextPending(bootNext))
    {
        return UefiBootNextCheck::NoBootNext;
    }
    if (enabled && *enabled != "Once")
    {
        return UefiBootNextCheck::EnabledNotOnce;
    }
    return UefiBootNextCheck::Ok;
}

/**
 * @brief Boot.BootNext as sent in a PATCH: a reference, or null to clear it
 * (GET reports null when no BootNext is pending).
 */
using BootNextPatch = std::variant<std::string, std::nullptr_t>;

/** @return the BootNext string a PATCH value stands for; null clears it. */
inline std::string bootNextFromPatch(const BootNextPatch& patch)
{
    if (const std::string* value = std::get_if<std::string>(&patch))
    {
        return *value;
    }
    return "";
}

struct BootPatchError
{
    std::string property;
    std::string value;
};

/**
 * @brief Validate the boot properties of a system PATCH before anything is
 * applied, so a rejected request changes nothing.
 *
 * BootNext must be empty or a well-formed reference. BootOrder entries must be
 * well-formed and unique, and, once the BIOS has published its boot options,
 * must name a known option. The BIOS remains the authority on what order it
 * applies.
 *
 * @return the first offending property and value, or nullopt when acceptable.
 */
inline std::optional<BootPatchError> validateBootPatch(
    const std::optional<std::vector<std::string>>& order,
    const std::optional<std::string>& bootNext, const BootOptionStore& store)
{
    if (bootNext)
    {
        if (std::optional<std::string> bad = validateBootNext(*bootNext))
        {
            return BootPatchError{"BootNext", *bad};
        }
    }
    if (order)
    {
        if (std::optional<std::string> bad = validateBootOrder(*order))
        {
            return BootPatchError{"BootOrder", *bad};
        }
        if (!store.list().empty())
        {
            for (const std::string& reference : *order)
            {
                if (!store.find(reference))
                {
                    return BootPatchError{"BootOrder", reference};
                }
            }
        }
    }
    return std::nullopt;
}

} // namespace boot_options
} // namespace redfish
