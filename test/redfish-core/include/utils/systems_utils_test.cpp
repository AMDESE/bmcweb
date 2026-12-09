// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors

#include "async_resp.hpp"
#include "bmcweb_config.h"
#include "dbus_utility.hpp"
#include "utils/systems_utils.hpp"

#include <nlohmann/json.hpp>

#include <memory>
#include <string>

#include <gtest/gtest.h>

namespace redfish
{
namespace
{

TEST(SystemsUtils, IndexMatchingObjectPath)
{
    auto asyncResp = std::make_shared<bmcweb::AsyncResp>();

    std::string objectPath;
    std::string service;

    const dbus::utility::MapperGetSubTreeResponse subtree = {
        {"/xyz/openbmc_project/control/host1",
         {{"xyz.openbmc_project.Settings", {}}}},
        {"/xyz/openbmc_project/control/host2/policy/TPMEnable",
         {{"xyz.openbmc_project.Settings", {}}}},
        {"/xyz/openbmc_project/control/host10/policy/TPMEnable",
         {{"xyz.openbmc_project.Settings", {}}}},
        {"/xyz/openbmc_project/control/host999/",
         {{"xyz.openbmc_project.Settings", {}}}}};

    EXPECT_TRUE(systems_utils::indexMatchingSubTreeMapObjectPath(
        asyncResp, 1, subtree, objectPath, service));
    EXPECT_TRUE(systems_utils::indexMatchingSubTreeMapObjectPath(
        asyncResp, 2, subtree, objectPath, service));
    EXPECT_TRUE(systems_utils::indexMatchingSubTreeMapObjectPath(
        asyncResp, 10, subtree, objectPath, service));
    EXPECT_TRUE(systems_utils::indexMatchingSubTreeMapObjectPath(
        asyncResp, 999, subtree, objectPath, service));
    EXPECT_FALSE(systems_utils::indexMatchingSubTreeMapObjectPath(
        asyncResp, 100, subtree, objectPath, service));
    EXPECT_FALSE(systems_utils::indexMatchingSubTreeMapObjectPath(
        asyncResp, 11, subtree, objectPath, service));
    EXPECT_FALSE(systems_utils::indexMatchingSubTreeMapObjectPath(
        asyncResp, 0, subtree, objectPath, service));

    systems_utils::indexMatchingSubTreeMapObjectPath(asyncResp, 1, subtree,
                                                     objectPath, service);
    EXPECT_EQ(objectPath, "/xyz/openbmc_project/control/host1");
    EXPECT_EQ(service, "xyz.openbmc_project.Settings");

    systems_utils::indexMatchingSubTreeMapObjectPath(asyncResp, 10, subtree,
                                                     objectPath, service);
    EXPECT_EQ(objectPath,
              "/xyz/openbmc_project/control/host10/policy/TPMEnable");

    systems_utils::indexMatchingSubTreeMapObjectPath(asyncResp, 999, subtree,
                                                     objectPath, service);
    EXPECT_EQ(objectPath, "/xyz/openbmc_project/control/host999/");
}

// Every member listed in the Systems collection must be a real
// ComputerSystem. A single-host BMC (no ManagedHost objects on D-Bus) must
// list only the configured system, not placeholder entries that return 404.
TEST(SystemsUtils, SingleHostCollectionListsOnlyConfiguredSystem)
{
    auto asyncResp = std::make_shared<bmcweb::AsyncResp>();
    const boost::system::error_code ec;
    const dbus::utility::MapperGetSubTreePathsResponse objects;

    systems_utils::handleSystemCollectionMembers(asyncResp, ec, objects);

    const nlohmann::json& members = asyncResp->res.jsonValue["Members"];
    ASSERT_TRUE(members.is_array());
    ASSERT_GE(members.size(), 1U);
    EXPECT_EQ(members[0]["@odata.id"],
              std::string("/redfish/v1/Systems/") +
                  std::string(BMCWEB_REDFISH_SYSTEM_URI_NAME));
    for (const nlohmann::json& member : members)
    {
        EXPECT_NE(member["@odata.id"], "/redfish/v1/Systems/Device");
    }
    EXPECT_EQ(asyncResp->res.jsonValue["Members@odata.count"], members.size());
}
} // namespace
} // namespace redfish
