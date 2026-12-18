// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors

#include "utils/boot_options_utils.hpp"

#include <nlohmann/json.hpp>

#include <optional>
#include <string>
#include <vector>

#include <gtest/gtest.h>

namespace redfish
{
namespace boot_options
{
namespace
{

TEST(BootOptionsUtils, ReferenceMustBeBootAndFourHexDigits)
{
    EXPECT_TRUE(isValidReference("Boot0001"));
    EXPECT_TRUE(isValidReference("Boot00aF"));
    EXPECT_FALSE(isValidReference("Boot001"));
    EXPECT_FALSE(isValidReference("Boot00010"));
    EXPECT_FALSE(isValidReference("Boot00G1"));
    EXPECT_FALSE(isValidReference("boot0001"));
    EXPECT_FALSE(isValidReference(""));
}

TEST(BootOptionsUtils, AliasMustBeABootSource)
{
    EXPECT_TRUE(isValidAlias("UefiHttp"));
    EXPECT_TRUE(isValidAlias("Pxe"));
    EXPECT_TRUE(isValidAlias("Hdd"));
    EXPECT_FALSE(isValidAlias("uefihttp"));
    EXPECT_FALSE(isValidAlias("HTTP"));
    EXPECT_FALSE(isValidAlias(""));
}

TEST(BootOptionsUtils, CreateBodySetsPropertiesAndIgnoresReadOnlyOnes)
{
    nlohmann::json body = {
        {"@odata.type", "#BootOption.v1_0_4.BootOption"},
        {"Id", "ignored"},
        {"Name", "ignored"},
        {"BootOptionReference", "Boot0004"},
        {"DisplayName", "UEFI HTTPv4 (MAC:B8E924176D72)"},
        {"UefiDevicePath",
         "PciRoot(0x0)/Pci(0x1C,0x0)/MAC(B8E924176D72,0x1)/IPv4(0.0.0.0,TCP,"
         "DHCP,0.0.0.0,0.0.0.0,0.0.0.0)/Uri()"},
        {"Alias", "UefiHttp"},
        {"BootOptionEnabled", true}};
    BootOptionRecord record;
    EXPECT_FALSE(applyBootOptionBody(body, record, true).has_value());
    EXPECT_EQ(record.reference, "Boot0004");
    EXPECT_EQ(record.displayName, "UEFI HTTPv4 (MAC:B8E924176D72)");
    ASSERT_TRUE(record.uefiDevicePath.has_value());
    EXPECT_TRUE(record.uefiDevicePath->ends_with("/Uri()"));
    EXPECT_EQ(record.alias, "UefiHttp");
    EXPECT_EQ(record.enabled, true);
}

TEST(BootOptionsUtils, BadBodiesNameTheOffendingProperty)
{
    BootOptionRecord record;
    record.reference = "Boot0001";

    auto unknown = applyBootOptionBody({{"Colour", "red"}}, record, false);
    ASSERT_TRUE(unknown.has_value());
    EXPECT_EQ(unknown->kind, BodyError::Kind::PropertyUnknown);
    EXPECT_EQ(unknown->property, "Colour");

    auto alias = applyBootOptionBody({{"Alias", "Nope"}}, record, false);
    ASSERT_TRUE(alias.has_value());
    EXPECT_EQ(alias->kind, BodyError::Kind::PropertyValueIncorrect);
    EXPECT_EQ(alias->property, "Alias");

    auto type = applyBootOptionBody({{"DisplayName", 5}}, record, false);
    ASSERT_TRUE(type.has_value());
    EXPECT_EQ(type->kind, BodyError::Kind::PropertyTypeError);

    auto enabled =
        applyBootOptionBody({{"BootOptionEnabled", "yes"}}, record, false);
    ASSERT_TRUE(enabled.has_value());
    EXPECT_EQ(enabled->kind, BodyError::Kind::PropertyTypeError);

    auto notObject = applyBootOptionBody(nlohmann::json::array(), record, true);
    ASSERT_TRUE(notObject.has_value());
    EXPECT_EQ(notObject->kind, BodyError::Kind::NotAnObject);
}

TEST(BootOptionsUtils, ReferenceChangesOnlyOnCreate)
{
    BootOptionRecord record;
    record.reference = "Boot0001";

    auto sameOnUpdate = applyBootOptionBody(
        {{"BootOptionReference", "Boot0001"}}, record, false);
    EXPECT_FALSE(sameOnUpdate.has_value());

    auto changedOnUpdate = applyBootOptionBody(
        {{"BootOptionReference", "Boot0002"}}, record, false);
    ASSERT_TRUE(changedOnUpdate.has_value());
    EXPECT_EQ(changedOnUpdate->kind, BodyError::Kind::PropertyValueIncorrect);
    EXPECT_EQ(record.reference, "Boot0001");

    auto invalid =
        applyBootOptionBody({{"BootOptionReference", "Boot2"}}, record, true);
    ASSERT_TRUE(invalid.has_value());
    EXPECT_EQ(invalid->kind, BodyError::Kind::PropertyValueIncorrect);
}

TEST(BootOptionsUtils, NullClearsAnOptionalProperty)
{
    BootOptionRecord record;
    record.reference = "Boot0001";
    record.alias = "Pxe";
    record.enabled = false;
    EXPECT_FALSE(
        applyBootOptionBody(
            {{"Alias", nullptr}, {"BootOptionEnabled", nullptr}}, record, false)
            .has_value());
    EXPECT_FALSE(record.alias.has_value());
    EXPECT_FALSE(record.enabled.has_value());
}

// The shape NICo's generic DMTF boot-order driver reads: Id and
// BootOptionReference agree, and Alias, UefiDevicePath and BootOptionEnabled
// are present exactly when set.
TEST(BootOptionsUtils, ResourceJsonCarriesTheDmtfProperties)
{
    BootOptionRecord record;
    record.reference = "Boot0004";
    record.displayName = "UEFI HTTPv4 (MAC:B8E924176D72)";
    record.uefiDevicePath = "MAC(B8E924176D72,0x1)/IPv4(0.0.0.0)/Uri()";
    record.alias = "UefiHttp";
    record.enabled = true;
    nlohmann::json json = toJson(record, "system");
    EXPECT_EQ(json["@odata.id"],
              "/redfish/v1/Systems/system/BootOptions/Boot0004");
    EXPECT_EQ(json["@odata.type"], "#BootOption.v1_0_4.BootOption");
    EXPECT_EQ(json["Id"], "Boot0004");
    EXPECT_EQ(json["BootOptionReference"], "Boot0004");
    EXPECT_EQ(json["Name"], "UEFI HTTPv4 (MAC:B8E924176D72)");
    EXPECT_EQ(json["DisplayName"], "UEFI HTTPv4 (MAC:B8E924176D72)");
    EXPECT_EQ(json["UefiDevicePath"],
              "MAC(B8E924176D72,0x1)/IPv4(0.0.0.0)/Uri()");
    EXPECT_EQ(json["Alias"], "UefiHttp");
    EXPECT_EQ(json["BootOptionEnabled"], true);

    BootOptionRecord bare;
    bare.reference = "Boot0001";
    nlohmann::json bareJson = toJson(bare, "system");
    EXPECT_EQ(bareJson["Name"], "Boot0001");
    EXPECT_FALSE(bareJson.contains("DisplayName"));
    EXPECT_FALSE(bareJson.contains("UefiDevicePath"));
    EXPECT_FALSE(bareJson.contains("Alias"));
    EXPECT_FALSE(bareJson.contains("BootOptionEnabled"));
}

TEST(BootOptionsUtils, CollectionListsMembersWithACount)
{
    BootOptionRecord first;
    first.reference = "Boot0001";
    BootOptionRecord second;
    second.reference = "Boot0002";
    nlohmann::json json = collectionToJson({first, second}, "system");
    EXPECT_EQ(json["@odata.id"], "/redfish/v1/Systems/system/BootOptions");
    EXPECT_EQ(json["@odata.type"],
              "#BootOptionCollection.BootOptionCollection");
    EXPECT_EQ(json["Members@odata.count"], 2);
    ASSERT_EQ(json["Members"].size(), 2U);
    EXPECT_EQ(json["Members"][1]["@odata.id"],
              "/redfish/v1/Systems/system/BootOptions/Boot0002");
    EXPECT_EQ(collectionToJson({}, "system")["Members@odata.count"], 0);
}

TEST(BootOptionsUtils, BootOrderEntriesMustBeValidAndUnique)
{
    EXPECT_FALSE(validateBootOrder({}).has_value());
    EXPECT_FALSE(validateBootOrder({"Boot0004", "Boot0001"}).has_value());
    EXPECT_EQ(validateBootOrder({"Boot0004", "nope"}), "nope");
    EXPECT_EQ(validateBootOrder({"Boot0004", "Boot0001", "Boot0004"}),
              "Boot0004");
}

TEST(BootOptionsUtils, BootNextIsEmptyOrAWellFormedReference)
{
    BootOptionStore store;

    EXPECT_FALSE(validateBootNext("").has_value());
    EXPECT_FALSE(validateBootNext("Boot0001").has_value());
    EXPECT_FALSE(validateBootNext("Boot0002").has_value());
    EXPECT_EQ(validateBootNext("nope"), "nope");
    EXPECT_EQ(validateBootNext("Boot12"), "Boot12");

    EXPECT_TRUE(store.getBootNext().empty());
    store.setBootNext("Boot0001");
    EXPECT_EQ(store.getBootNext(), "Boot0001");
    store.setUefiTarget("PciRoot(0x0)/Pci(0x1,0x0)");
    EXPECT_EQ(store.getUefiTarget(), "PciRoot(0x0)/Pci(0x1,0x0)");
}

TEST(BootOptionsUtils, StorePutFindEraseAndBootOrder)
{
    BootOptionStore store;
    BootOptionRecord first;
    first.reference = "Boot0002";
    first.alias = "Pxe";
    BootOptionRecord second;
    second.reference = "Boot0001";

    EXPECT_TRUE(store.put(first));
    EXPECT_TRUE(store.put(second));
    first.alias = "UefiHttp";
    EXPECT_FALSE(store.put(first));

    std::vector<BootOptionRecord> listed = store.list();
    ASSERT_EQ(listed.size(), 2U);
    EXPECT_EQ(listed[0].reference, "Boot0001");
    EXPECT_EQ(listed[1].reference, "Boot0002");
    ASSERT_TRUE(store.find("Boot0002").has_value());
    EXPECT_EQ(store.find("Boot0002")->alias, "UefiHttp");
    EXPECT_FALSE(store.find("Boot0003").has_value());

    store.setBootOrder({"Boot0002", "Boot0001"});
    EXPECT_TRUE(store.erase("Boot0002"));
    EXPECT_FALSE(store.erase("Boot0002"));
    EXPECT_EQ(store.bootOrder(), std::vector<std::string>{"Boot0001"});
    EXPECT_FALSE(store.find("Boot0002").has_value());
}

TEST(BootOptionsUtils, UefiBootNextIsListedOnlyWhileABootNextIsPending)
{
    EXPECT_FALSE(uefiBootNextPending(""));
    EXPECT_TRUE(uefiBootNextPending("Boot0010"));
}

TEST(BootOptionsUtils, UefiBootNextTargetNeedsAPendingBootNext)
{
    EXPECT_EQ(checkUefiBootNextTarget("", std::nullopt),
              UefiBootNextCheck::NoBootNext);
    EXPECT_EQ(checkUefiBootNextTarget("", "Once"),
              UefiBootNextCheck::NoBootNext);
    EXPECT_EQ(checkUefiBootNextTarget("Boot0010", std::nullopt),
              UefiBootNextCheck::Ok);
    EXPECT_EQ(checkUefiBootNextTarget("Boot0010", "Once"),
              UefiBootNextCheck::Ok);
}

TEST(BootOptionsUtils, UefiBootNextTargetIsOneTimeOnly)
{
    EXPECT_EQ(checkUefiBootNextTarget("Boot0010", "Continuous"),
              UefiBootNextCheck::EnabledNotOnce);
    EXPECT_EQ(checkUefiBootNextTarget("Boot0010", "Disabled"),
              UefiBootNextCheck::EnabledNotOnce);
}

TEST(BootOptionsUtils, EffectiveBootNextPrefersTheValueInTheSameRequest)
{
    EXPECT_EQ(effectiveBootNext(std::nullopt, "Boot0001"), "Boot0001");
    EXPECT_EQ(effectiveBootNext(std::string("Boot0010"), "Boot0001"),
              "Boot0010");
    EXPECT_EQ(effectiveBootNext(std::string(""), "Boot0001"), "");
}

BootOptionRecord makeRecord(const std::string& reference)
{
    BootOptionRecord record;
    record.reference = reference;
    return record;
}

TEST(BootOptionsUtils, BootPatchValidationAcceptsAValidPatch)
{
    BootOptionStore store;
    store.put(makeRecord("Boot0001"));
    store.put(makeRecord("Boot0002"));
    EXPECT_FALSE(
        validateBootPatch(std::vector<std::string>{"Boot0002", "Boot0001"},
                          std::string("Boot0001"), store));
    EXPECT_FALSE(validateBootPatch(std::nullopt, std::nullopt, store));
}

TEST(BootOptionsUtils, BootPatchValidationRejectsABadBootNext)
{
    BootOptionStore store;
    std::optional<BootPatchError> err =
        validateBootPatch(std::nullopt, std::string("nonsense"), store);
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(err->property, "BootNext");
    EXPECT_EQ(err->value, "nonsense");
}

TEST(BootOptionsUtils, BootPatchValidationRejectsADuplicateBootOrder)
{
    BootOptionStore store;
    std::optional<BootPatchError> err = validateBootPatch(
        std::vector<std::string>{"Boot0001", "Boot0001"}, std::nullopt, store);
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(err->property, "BootOrder");
    EXPECT_EQ(err->value, "Boot0001");
}

TEST(BootOptionsUtils, BootPatchValidationRejectsUnknownOptionsOnceKnown)
{
    BootOptionStore store;
    // No options published yet: the BIOS sends system properties first, so a
    // well-formed order is accepted.
    EXPECT_FALSE(validateBootPatch(std::vector<std::string>{"Boot0009"},
                                   std::nullopt, store));
    store.put(makeRecord("Boot0001"));
    std::optional<BootPatchError> err = validateBootPatch(
        std::vector<std::string>{"Boot0001", "Boot0009"}, std::nullopt, store);
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(err->property, "BootOrder");
    EXPECT_EQ(err->value, "Boot0009");
}

TEST(BootOptionsUtils, BootPatchValidationReportsBootNextBeforeBootOrder)
{
    BootOptionStore store;
    std::optional<BootPatchError> err =
        validateBootPatch(std::vector<std::string>{"Boot0001", "Boot0001"},
                          std::string("bad"), store);
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(err->property, "BootNext");
}

TEST(BootOptionsUtils, BootNextPatchAcceptsNullAsClear)
{
    EXPECT_EQ(bootNextFromPatch(BootNextPatch(nullptr)), "");
    EXPECT_EQ(bootNextFromPatch(BootNextPatch(std::string("Boot0010"))),
              "Boot0010");
    EXPECT_EQ(bootNextFromPatch(BootNextPatch(std::string(""))), "");
}

} // namespace
} // namespace boot_options
} // namespace redfish
