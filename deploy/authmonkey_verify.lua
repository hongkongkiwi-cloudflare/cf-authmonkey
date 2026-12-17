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

-- Extract a string member from a flat JSON object with proper escape
-- decoding. A regex/pattern match truncates values containing quotes.
local function json_string(body, key)
    local needle = '"' .. key .. '":'
    local pos = body:find(needle, 1, true)
    if not pos then
        return nil
    end
    local i = pos + #needle
    while i <= #body and body:sub(i, i):match("%s") do
        i = i + 1
    end
    if body:sub(i, i) ~= '"' then
        return nil
    end
    i = i + 1
    local out = {}
    while i <= #body do
        local c = body:sub(i, i)
        if c == '"' then
            return table.concat(out)
        elseif c == "\\" then
            i = i + 1
            local e = body:sub(i, i)
            if e == '"' or e == "\\" or e == "/" then
                out[#out + 1] = e
            elseif e == "b" then
                out[#out + 1] = "\b"
            elseif e == "f" then
                out[#out + 1] = "\f"
            elseif e == "n" then
                out[#out + 1] = "\n"
            elseif e == "r" then
                out[#out + 1] = "\r"
            elseif e == "t" then
                out[#out + 1] = "\t"
            elseif e == "u" then
                local code = tonumber(body:sub(i + 1, i + 4), 16)
                if code then
                    if code < 0x80 then
                        out[#out + 1] = string.char(code)
                    elseif code < 0x800 then
                        out[#out + 1] = string.char(
                            0xC0 + math.floor(code / 0x40),
                            0x80 + (code % 0x40)
                        )
                    else
                        out[#out + 1] = string.char(
                            0xE0 + math.floor(code / 0x1000),
                            0x80 + (math.floor(code / 0x40) % 0x40),
                            0x80 + (code % 0x40)
                        )
                    end
                end
                i = i + 4
            else
                out[#out + 1] = e
            end
        else
            out[#out + 1] = c
        end
        i = i + 1
    end
    return nil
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
    h("x-forwarded-for", str(txn.sf:req_fhdr("x-forwarded-for")))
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
        ["x-remote-user"] = json_string(body, "sub"),
        ["x-remote-name"] = json_string(body, "name"),
        ["x-remote-email"] = json_string(body, "email"),
        ["x-remote-groups"] = json_string(body, "groups"),
    }
    for name, value in pairs(identity) do
        if value and value ~= "" then
            txn.http:req_set_header(name, value)
        end
    end
end)
