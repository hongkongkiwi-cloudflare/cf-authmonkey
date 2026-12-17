{#  AuthMonkey SSO: settings, service control and user management.  #}

<ul class="nav nav-tabs" role="tablist" id="gtabs">
    <li class="active"><a data-toggle="tab" href="#settings"><b class="fa fa-cog fa-fw"></b> {{ lang._('Settings') }}</a></li>
    <li><a data-toggle="tab" href="#users"><b class="fa fa-users fa-fw"></b> {{ lang._('Users') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="settings" class="tab-pane fade in active">
        {{ partial("layout_partials/base_form",['fields':generalForm,'id':'frm_general_settings']) }}
        <div class="row" style="margin-top:10px">
            <div class="col-xs-12">
                <button class="btn btn-primary" id="saveAct" type="button"><i class="fa fa-save fa-fw"></i> {{ lang._('Save & apply') }}</button>
                <button class="btn btn-default" id="startAct" type="button"><i class="fa fa-play fa-fw"></i> {{ lang._('Start') }}</button>
                <button class="btn btn-default" id="stopAct" type="button"><i class="fa fa-stop fa-fw"></i> {{ lang._('Stop') }}</button>
                <button class="btn btn-default" id="restartAct" type="button"><i class="fa fa-refresh fa-fw"></i> {{ lang._('Restart') }}</button>
                <span id="statusPill" class="label label-default">…</span>
            </div>
        </div>
        <div class="alert alert-info" role="alert" style="margin-top:10px">
            {{ lang._('Extra config (TOML) is where [[sources]] (Google/GitHub/OIDC logins), [[clients]] (MCP servers and apps allowed to use this IdP, with allow_introspect for token validation), [[policies]] (per-app group rules), and [smtp] + magic_links (email sign-in links) go. Client and SMTP secrets are read from /etc/rc.conf.d/authmonkey_secrets via *_env keys. Users manage their own password, sessions and authorized apps at /account; all apps must be subdomains of the cookie domain.') }}
        </div>
    </div>

    <div id="users" class="tab-pane fade">
        <table class="table table-striped" id="userGrid">
            <thead>
            <tr>
                <th>{{ lang._('Username') }}</th>
                <th>{{ lang._('Display name') }}</th>
                <th>{{ lang._('Email') }}</th>
                <th>{{ lang._('Groups') }}</th>
                <th>{{ lang._('Enabled') }}</th>
                <th></th>
            </tr>
            </thead>
            <tbody></tbody>
        </table>
        <h3>{{ lang._('Add user') }}</h3>
        <div class="form-inline" id="addUserForm">
            <input type="text" id="nu_username" placeholder="username (a-z0-9._-)" class="form-control">
            <input type="text" id="nu_groups" placeholder="groups, comma separated" class="form-control">
            <input type="text" id="nu_display" placeholder="display name" class="form-control">
            <input type="password" id="nu_password" placeholder="password (min 8 chars)" class="form-control">
            <button class="btn btn-primary" id="addUserAct" type="button"><i class="fa fa-plus fa-fw"></i> {{ lang._('Add') }}</button>
        </div>
    </div>
</div>

<script>
    "use strict";

    function refreshStatus() {
        ajaxGet("/api/authmonkey/service/status", {}, function (data) {
            const pill = $("#statusPill");
            pill.removeClass("label-default label-success label-danger");
            if (data.status === "running") {
                pill.addClass("label-success");
                pill.text("running");
            } else {
                pill.addClass("label-danger");
                pill.text("stopped");
            }
        });
    }

    function saveAndApply() {
        saveFormToEndpoint("/api/authmonkey/general/set", "frm_general_settings", function () {
            ajaxCallPost("/api/authmonkey/service/reconfigure", {}, function () {
                refreshStatus();
            });
        });
    }

    function serviceAction(action) {
        ajaxCallPost("/api/authmonkey/service/" + action, {}, function () {
            refreshStatus();
        });
    }

    function loadUsers() {
        ajaxGet("/api/authmonkey/users/search", {}, function (data) {
            const tbody = $("#userGrid tbody").empty();
            (data.rows || []).forEach(function (u) {
                const tr = $("<tr/>");
                tr.append($("<td/>").text(u.username || ""));
                tr.append($("<td/>").text(u.display_name || ""));
                tr.append($("<td/>").text(u.email || ""));
                tr.append($("<td/>").text((u.groups || []).join(", ")));
                tr.append($("<td/>").text(u.enabled ? "yes" : "no"));
                const btns = $("<td/>");
                btns.append(
                    $('<button class="btn btn-xs btn-default act-toggle"/>')
                        .text(u.enabled ? "disable" : "enable")
                        .data("u", u.username)
                        .data("to", u.enabled ? "0" : "1")
                );
                btns.append($('<button class="btn btn-xs btn-default act-passwd"/>').text("password").data("u", u.username));
                btns.append($('<button class="btn btn-xs btn-default act-unlock"/>').text("unlock").data("u", u.username));
                btns.append($('<button class="btn btn-xs btn-default act-mfa"/>').text("reset MFA").data("u", u.username));
                btns.append($('<button class="btn btn-xs btn-default act-revoke"/>').text("revoke sessions").data("u", u.username));
                btns.append($('<button class="btn btn-xs btn-danger act-del"/>').text("delete").data("u", u.username));
                tr.append(btns);
                tbody.append(tr);
            });
        });
    }

    $(function () {
        mapDataToFormUI({"frm_general_settings": "/api/authmonkey/general/get"}).done(function () {
            refreshStatus();
        });

        $("#saveAct").on("click", saveAndApply);
        $("#startAct").on("click", function () { serviceAction("start"); });
        $("#stopAct").on("click", function () { serviceAction("stop"); });
        $("#restartAct").on("click", function () { serviceAction("restart"); });

        $("#addUserAct").on("click", function () {
            ajaxCallPost("/api/authmonkey/users/add", {
                username: $("#nu_username").val(),
                groups: $("#nu_groups").val(),
                display: $("#nu_display").val(),
                password: $("#nu_password").val()
            }, function (data) {
                if (data.result !== "saved") {
                    alert(data.output || JSON.stringify(data.validations || data));
                }
                $("#nu_password").val("");
                loadUsers();
            });
        });

        $("#userGrid").on("click", ".act-del", function () {
            const u = $(this).data("u");
            if (confirm("Delete user " + u + "?")) {
                ajaxCallPost("/api/authmonkey/users/del", { username: u }, function () { loadUsers(); });
            }
        });

        $("#userGrid").on("click", ".act-toggle", function () {
            ajaxCallPost("/api/authmonkey/users/toggle", { username: $(this).data("u"), enabled: $(this).data("to") }, function () { loadUsers(); });
        });

        $("#userGrid").on("click", ".act-passwd", function () {
            const u = $(this).data("u");
            const pw = prompt("New password for " + u + " (min 8 chars):");
            if (pw && pw.length >= 8) {
                ajaxCallPost("/api/authmonkey/users/password", { username: u, password: pw }, function (data) {
                    if (data.result !== "saved") { alert(data.output || "failed"); }
                });
            }
        });

        $("#userGrid").on("click", ".act-unlock", function () {
            ajaxCallPost("/api/authmonkey/users/unlock", { username: $(this).data("u") }, function (data) {
                if (data.result !== "saved") { alert(data.output || "failed"); }
            });
        });

        $("#userGrid").on("click", ".act-mfa", function () {
            const u = $(this).data("u");
            if (confirm("Reset TOTP, recovery codes and passkeys for " + u + "?")) {
                ajaxCallPost("/api/authmonkey/users/mfaReset", { username: u }, function (data) {
                    if (data.result !== "saved") { alert(data.output || "failed"); }
                    loadUsers();
                });
            }
        });

        $("#userGrid").on("click", ".act-revoke", function () {
            const u = $(this).data("u");
            if (confirm("Sign out all sessions and revoke app tokens for " + u + "?")) {
                ajaxCallPost("/api/authmonkey/users/revokeSessions", { username: u }, function (data) {
                    if (data.result !== "saved") { alert(data.output || "failed"); }
                });
            }
        });

        $('a[href="#users"]').on("shown.bs.tab", function () {
            loadUsers();
        });

        refreshStatus();
    });
</script>
