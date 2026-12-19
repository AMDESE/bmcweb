// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "bmcweb_config.h"

#include "app.hpp"
#include "async_resp.hpp"
#include "error_messages.hpp"
#include "http_request.hpp"
#include "query.hpp"
#include "registries/privilege_registry.hpp"
#include "utils/boot_options_utils.hpp"

#include <boost/beast/http/field.hpp>
#include <boost/beast/http/status.hpp>
#include <boost/beast/http/verb.hpp>
#include <nlohmann/json.hpp>

#include <format>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace redfish
{
namespace boot_options
{

inline std::string systemUri()
{
    return std::format("/redfish/v1/Systems/{}",
                       BMCWEB_REDFISH_SYSTEM_URI_NAME);
}

inline void reportBodyError(crow::Response& res, const BodyError& error)
{
    switch (error.kind)
    {
        case BodyError::Kind::NotAnObject:
            messages::malformedJSON(res);
            break;
        case BodyError::Kind::PropertyUnknown:
            messages::propertyUnknown(res, error.property);
            break;
        case BodyError::Kind::PropertyTypeError:
            messages::propertyValueTypeError(res, error.value, error.property);
            break;
        case BodyError::Kind::PropertyValueIncorrect:
            messages::propertyValueIncorrect(res, error.property, error.value);
            break;
    }
}

/** True for the one single-host system this service exposes. */
inline bool systemExists(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                         const std::string& systemName)
{
    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return false;
    }
    if (systemName != BMCWEB_REDFISH_SYSTEM_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return false;
    }
    return true;
}

/**
 * @brief Add the BootOptions link and the boot order to a ComputerSystem GET.
 */
inline void addBootOptionsToSystem(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        return;
    }
    nlohmann::json& boot = asyncResp->res.jsonValue["Boot"];
    boot["BootOptions"]["@odata.id"] =
        std::format("{}/BootOptions", systemUri());
    boot["BootOrder"] = BootOptionStore::instance().bootOrder();
    const BootOptionStore& store = BootOptionStore::instance();
    if (store.getBootNext().empty())
    {
        boot["BootNext"] = nullptr;
    }
    else
    {
        boot["BootNext"] = store.getBootNext();
    }
    if (!store.getUefiTarget().empty())
    {
        boot["UefiTargetBootSourceOverride"] = store.getUefiTarget();
    }
}

inline void handleBootOptionCollectionGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (!systemExists(asyncResp, systemName))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/BootOptionCollection/BootOptionCollection.json>; rel=describedby");
    asyncResp->res.jsonValue = collectionToJson(
        BootOptionStore::instance().list(), BMCWEB_REDFISH_SYSTEM_URI_NAME);
}

inline void handleBootOptionCollectionPost(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (!systemExists(asyncResp, systemName))
    {
        return;
    }
    nlohmann::json body = nlohmann::json::parse(req.body(), nullptr, false);
    if (body.is_discarded())
    {
        messages::malformedJSON(asyncResp->res);
        return;
    }
    BootOptionRecord record;
    if (std::optional<BodyError> error =
            applyBootOptionBody(body, record, true))
    {
        reportBodyError(asyncResp->res, *error);
        return;
    }
    if (record.reference.empty())
    {
        messages::propertyMissing(asyncResp->res, "BootOptionReference");
        return;
    }
    BootOptionStore& store = BootOptionStore::instance();
    if (store.find(record.reference).has_value())
    {
        messages::resourceAlreadyExists(asyncResp->res, "BootOption",
                                        "BootOptionReference",
                                        record.reference);
        return;
    }
    store.put(record);
    asyncResp->res.result(boost::beast::http::status::created);
    asyncResp->res.addHeader(
        boost::beast::http::field::location,
        std::format("{}/BootOptions/{}", systemUri(), record.reference));
    asyncResp->res.jsonValue = toJson(record, BMCWEB_REDFISH_SYSTEM_URI_NAME);
}

inline void handleBootOptionGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName, const std::string& optionId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (!systemExists(asyncResp, systemName))
    {
        return;
    }
    std::optional<BootOptionRecord> record =
        BootOptionStore::instance().find(optionId);
    if (!record)
    {
        messages::resourceNotFound(asyncResp->res, "BootOption", optionId);
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/BootOption/BootOption.json>; rel=describedby");
    asyncResp->res.jsonValue = toJson(*record, BMCWEB_REDFISH_SYSTEM_URI_NAME);
}

/**
 * Update (PATCH) or create-or-replace (PUT) one boot option. The BIOS client
 * provisions a missing resource and fills in a present one; both verbs merge
 * the supplied properties.
 */
inline void updateBootOption(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName, const std::string& optionId,
    bool createIfMissing)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (!systemExists(asyncResp, systemName))
    {
        return;
    }
    if (!isValidReference(optionId))
    {
        messages::resourceNotFound(asyncResp->res, "BootOption", optionId);
        return;
    }
    nlohmann::json body = nlohmann::json::parse(req.body(), nullptr, false);
    if (body.is_discarded())
    {
        messages::malformedJSON(asyncResp->res);
        return;
    }
    BootOptionStore& store = BootOptionStore::instance();
    std::optional<BootOptionRecord> existing = store.find(optionId);
    if (!existing && !createIfMissing)
    {
        messages::resourceNotFound(asyncResp->res, "BootOption", optionId);
        return;
    }
    BootOptionRecord record;
    record.reference = optionId;
    if (existing)
    {
        record = *existing;
    }
    if (std::optional<BodyError> error =
            applyBootOptionBody(body, record, false))
    {
        reportBodyError(asyncResp->res, *error);
        return;
    }
    if (store.put(record))
    {
        asyncResp->res.result(boost::beast::http::status::created);
        asyncResp->res.addHeader(
            boost::beast::http::field::location,
            std::format("{}/BootOptions/{}", systemUri(), record.reference));
    }
    asyncResp->res.jsonValue = toJson(record, BMCWEB_REDFISH_SYSTEM_URI_NAME);
}

inline void handleBootOptionPatch(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName, const std::string& optionId)
{
    updateBootOption(app, req, asyncResp, systemName, optionId, false);
}

inline void handleBootOptionPut(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName, const std::string& optionId)
{
    updateBootOption(app, req, asyncResp, systemName, optionId, true);
}

inline void handleBootOptionDelete(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName, const std::string& optionId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (!systemExists(asyncResp, systemName))
    {
        return;
    }
    if (!BootOptionStore::instance().erase(optionId))
    {
        messages::resourceNotFound(asyncResp->res, "BootOption", optionId);
        return;
    }
    messages::success(asyncResp->res);
}

} // namespace boot_options

inline void requestRoutesBootOptions(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/BootOptions/")
        .privileges(redfish::privileges::getBootOptionCollection)
        .methods(boost::beast::http::verb::get)(std::bind_front(
            boot_options::handleBootOptionCollectionGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/BootOptions/")
        .privileges(redfish::privileges::postBootOptionCollection)
        .methods(boost::beast::http::verb::post)(std::bind_front(
            boot_options::handleBootOptionCollectionPost, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/BootOptions/<str>/")
        .privileges(redfish::privileges::getBootOption)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(boot_options::handleBootOptionGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/BootOptions/<str>/")
        .privileges(redfish::privileges::patchBootOption)
        .methods(boost::beast::http::verb::patch)(std::bind_front(
            boot_options::handleBootOptionPatch, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/BootOptions/<str>/")
        .privileges(redfish::privileges::putBootOption)
        .methods(boost::beast::http::verb::put)(
            std::bind_front(boot_options::handleBootOptionPut, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/BootOptions/<str>/")
        .privileges(redfish::privileges::deleteBootOption)
        .methods(boost::beast::http::verb::delete_)(std::bind_front(
            boot_options::handleBootOptionDelete, std::ref(app)));
}

} // namespace redfish
