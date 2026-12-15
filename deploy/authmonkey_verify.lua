-- AuthMonkey forward-auth gate for HAProxy 3.x.
--
-- Calls AuthMonkey's /api/verify with the client's cookie. A 200 marks the
-- request authenticated and forwards the identity (from the JSON body, which
-- is the only part of the auth response HAProxy's httpclient reliably
-- exposes) as x-remote-* request headers. Anything else leaves the request
-- unauthenticated; the frontend then redirects browsers to the portal and
-- answers API clients with 401.
local function first(value)
    if type(value) == "table" then
        return value[1]
    end
    return value
end

-- Sample fetches may hand back a table; header values must be plain strings.
local function str(value)
    local v = first(value)
    if v == nil then
        return nil
    end
    return tostring(v)
end

core.register_action("authmonkey_verify", { "http-req" }, function(txn)
    local headers = {}
    local function h(name, value)
        if value and value ~= "" then
            headers[name] = { value }
        end
    end
    h("x-forwarded-host", str(txn.sf:req_fhdr("host")))
    h("x-forwarded-method", str(txn.sf:method()))
    h("x-forwarded-proto", "http")
    h("x-forwarded-uri", str(txn.sf:path()))
    h("accept", str(txn.sf:req_fhdr("accept")))
    h("cookie", str(txn.sf:req_fhdr("cookie")))
    h("x-requested-with", str(txn.sf:req_fhdr("x-requested-with")))

    local client = core.httpclient()
    local res = client:get({
        url = "http://127.0.0.1:7272/api/verify",
        headers = headers,
        timeout = 2000,
    })
    if res == nil then
        txn:set_var("req.am_ok", 0)
        return
    end
    if (tonumber(res.status) or 0) ~= 200 then
        txn:set_var("req.am_ok", 0)
        return
    end

    txn:set_var("req.am_ok", 1)
    local body = tostring(res.body or "")
    local identity = {
        ["x-remote-user"] = body:match('"sub":"([^"]*)"'),
        ["x-remote-name"] = body:match('"name":"([^"]*)"'),
        ["x-remote-email"] = body:match('"email":"([^"]*)"'),
        ["x-remote-groups"] = body:match('"groups":"([^"]*)"'),
    }
    for name, value in pairs(identity) do
        if value and value ~= "" then
            txn.http:req_set_header(name, value)
        end
    end
end)
