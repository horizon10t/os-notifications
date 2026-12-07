{#
 # Copyright (C) 2026 os-notifications contributors
 # All rights reserved. BSD 2-Clause license, see LICENSE.
 #}

<style>
    .nf-section { padding: 14px 18px 18px; }
    .nf-actions { padding: 12px 18px 18px; }
    .nf-actions .btn { margin-right: 6px; }
    .nf-result { margin-left: 8px; }
    .nf-result.ok { color: #3c9a3c; }
    .nf-result.bad { color: #c9302c; }
    .nf-channel-head { margin: 0; padding: 14px 18px 4px; font-size: 16px; }
    .nf-channel-head .fa { width: 1.3em; }
    .nf-status-grid { display: flex; flex-wrap: wrap; gap: 8px 32px; margin-bottom: 10px; }
    .nf-status-grid div b { display: block; font-size: 11px; text-transform: uppercase; opacity: .65; font-weight: 600; }
    .nf-files li { list-style: none; }
    .nf-files { padding-left: 0; margin: 0; }
    #nf-history td { vertical-align: top; }
    #nf-history .nf-msg { opacity: .8; font-size: 12px; }
    #nf-history .nf-res { white-space: nowrap; font-size: 12px; }
    .nf-sev { display: inline-block; min-width: 64px; text-align: center; }
</style>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#tab-general"><i class="fa fa-cog fa-fw"></i> {{ lang._('General') }}</a></li>
    <li><a data-toggle="tab" href="#tab-events"><i class="fa fa-list-ul fa-fw"></i> {{ lang._('Events') }}</a></li>
    <li><a data-toggle="tab" href="#tab-channels"><i class="fa fa-paper-plane fa-fw"></i> {{ lang._('Channels') }}</a></li>
    <li><a data-toggle="tab" href="#tab-rules"><i class="fa fa-filter fa-fw"></i> {{ lang._('Log rules') }}</a></li>
    <li><a data-toggle="tab" href="#tab-history"><i class="fa fa-history fa-fw"></i> {{ lang._('History') }}</a></li>
</ul>

<div class="tab-content content-box">
    <!-- ------------------------------------------------------------ general -->
    <div id="tab-general" class="tab-pane fade in active">
        {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general']) }}
        <div class="nf-section">
            <h4>{{ lang._('Monitor status') }}</h4>
            <div class="nf-status-grid">
                <div><b>{{ lang._('State') }}</b><span id="nf-st-state">&hellip;</span></div>
                <div><b>{{ lang._('Channels') }}</b><span id="nf-st-channels">&hellip;</span></div>
                <div><b>{{ lang._('Sent since start') }}</b><span id="nf-st-sent">&ndash;</span></div>
                <div><b>{{ lang._('Waiting to retry') }}</b><span id="nf-st-pending">&ndash;</span></div>
                <div><b>{{ lang._('Firmware check') }}</b><span id="nf-st-firmware">&ndash;</span></div>
                <div><b>{{ lang._('Version') }}</b><span id="nf-st-version">&ndash;</span>
                    <button class="btn btn-xs btn-default" id="nf-btn-update-check" type="button">{{ lang._('Check for updates') }}</button>
                    <span id="nf-update-result" class="nf-result"></span></div>
            </div>
            <b>{{ lang._('Watched files') }}</b>
            <ul class="nf-files" id="nf-st-files"><li>&hellip;</li></ul>
            <div id="nf-st-errors" class="text-danger" style="margin-top:8px"></div>
        </div>
    </div>

    <!-- ------------------------------------------------------------- events -->
    <div id="tab-events" class="tab-pane fade">
        {{ partial("layout_partials/base_form", ['fields': eventsForm, 'id': 'frm_events']) }}
    </div>

    <!-- ----------------------------------------------------------- channels -->
    <div id="tab-channels" class="tab-pane fade">
        <h3 class="nf-channel-head"><i class="fa fa-envelope"></i> {{ lang._('Email') }}</h3>
        {{ partial("layout_partials/base_form", ['fields': emailForm, 'id': 'frm_email']) }}
        <div class="nf-actions">
            <button class="btn btn-default nf-test" data-channel="email" type="button"><i class="fa fa-paper-plane"></i> {{ lang._('Save and send test email') }}</button>
            <span class="nf-result" id="nf-test-email"></span>
        </div>
        <hr/>
        <h3 class="nf-channel-head"><i class="fa fa-telegram"></i> {{ lang._('Telegram') }}</h3>
        {{ partial("layout_partials/base_form", ['fields': telegramForm, 'id': 'frm_telegram']) }}
        <div class="nf-actions">
            <button class="btn btn-default nf-test" data-channel="telegram" type="button"><i class="fa fa-paper-plane"></i> {{ lang._('Save and send test message') }}</button>
            <span class="nf-result" id="nf-test-telegram"></span>
        </div>
        <hr/>
        <h3 class="nf-channel-head"><i class="fa fa-bell"></i> {{ lang._('ntfy') }}</h3>
        {{ partial("layout_partials/base_form", ['fields': ntfyForm, 'id': 'frm_ntfy']) }}
        <div class="nf-actions">
            <button class="btn btn-default nf-test" data-channel="ntfy" type="button"><i class="fa fa-paper-plane"></i> {{ lang._('Save and send test push') }}</button>
            <span class="nf-result" id="nf-test-ntfy"></span>
        </div>
        <hr/>
        <h3 class="nf-channel-head"><i class="fa fa-plug"></i> {{ lang._('Webhook') }}</h3>
        {{ partial("layout_partials/base_form", ['fields': webhookForm, 'id': 'frm_webhook']) }}
        <div class="nf-actions">
            <button class="btn btn-default nf-test" data-channel="webhook" type="button"><i class="fa fa-paper-plane"></i> {{ lang._('Save and send test webhook') }}</button>
            <span class="nf-result" id="nf-test-webhook"></span>
        </div>
    </div>

    <!-- -------------------------------------------------------------- rules -->
    <div id="tab-rules" class="tab-pane fade">
        <div class="nf-section">
            <p>{{ lang._('Send a notification when a new line in a log file matches a regular expression. Rules take effect within a few seconds of saving; they use the repeat suppression from the General tab.') }}</p>
        </div>
        <table id="grid-rules" class="table table-condensed table-hover table-striped" data-editDialog="DialogRule">
            <thead>
            <tr>
                <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                <th data-column-id="logfile" data-type="string">{{ lang._('Log file') }}</th>
                <th data-column-id="pattern" data-type="string">{{ lang._('Pattern') }}</th>
                <th data-column-id="severity" data-type="string" data-width="8em">{{ lang._('Severity') }}</th>
                <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
            <tr>
                <td></td>
                <td>
                    <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                    <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                </td>
            </tr>
            </tfoot>
        </table>
    </div>

    <!-- ------------------------------------------------------------ history -->
    <div id="tab-history" class="tab-pane fade">
        <div class="nf-actions">
            <button class="btn btn-default" id="nf-btn-history" type="button"><i class="fa fa-refresh"></i> {{ lang._('Refresh') }}</button>
            <button class="btn btn-default" id="nf-btn-clear" type="button"><i class="fa fa-trash"></i> {{ lang._('Clear history') }}</button>
        </div>
        <table class="table table-condensed table-striped" id="nf-history">
            <thead><tr>
                <th style="width:150px">{{ lang._('Time') }}</th>
                <th style="width:90px">{{ lang._('Severity') }}</th>
                <th>{{ lang._('Event') }}</th>
                <th style="width:220px">{{ lang._('Delivery') }}</th>
            </tr></thead>
            <tbody><tr><td colspan="4">&hellip;</td></tr></tbody>
        </table>
    </div>
</div>

<div id="nf-apply-bar" style="margin-top:12px">
    <div class="content-box nf-actions">
        <button class="btn btn-primary" id="nf-btn-apply" type="button"><b>{{ lang._('Apply') }}</b> <i id="nf-apply-progress"></i></button>
        <span class="nf-result" id="nf-apply-result"></span>
    </div>
</div>

{{ partial("layout_partials/base_dialog", ['fields': ruleForm, 'id': 'DialogRule', 'label': lang._('Edit log rule')]) }}

<script>
$(function () {
    'use strict';
    const SETTINGS = '/api/notifications/settings/';
    const TOOLS = '/api/notifications/tools/';
    const FORMS = ['frm_general', 'frm_events', 'frm_email', 'frm_telegram', 'frm_ntfy', 'frm_webhook'];
    const SEV_CLASS = {info: 'label-info', warning: 'label-warning', critical: 'label-danger'};
    let autoChecked = false;

    function esc(text) {
        return $('<div/>').text(text == null ? '' : String(text)).html();
    }
    function fmtTime(sec) {
        if (!sec) { return '&ndash;'; }
        const d = new Date(sec * 1000);
        const p = function (n) { return (n < 10 ? '0' : '') + n; };
        return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
    }
    function result(el, ok, text) {
        $(el).removeClass('ok bad').addClass(ok ? 'ok' : 'bad').html((ok ? '<i class="fa fa-check"></i> ' : '<i class="fa fa-times"></i> ') + esc(text));
    }

    // ------------------------------------------------------------- settings
    function loadSettings() {
        const map = {};
        FORMS.forEach(function (f) { map[f] = SETTINGS + 'get'; });
        return mapDataToFormUI(map).done(function (data) {
            $('.selectpicker').selectpicker('refresh');
            const general = (((data.frm_general || {}).notifications || {}).general || {});
            if (general.update_check === '1' && !autoChecked) { autoChecked = true; checkPlugin(); }
        });
    }

    // Saves every form one after the other (same pattern as os-starlink); fail() shows where the error is.
    function saveAll(done, fail) {
        let i = 0;
        const failed = function () {
            const pane = $('.has-error').first().closest('.tab-pane');
            if (pane.length) { $('a[href="#' + pane.attr('id') + '"]').tab('show'); }
            if (fail) { fail(); }
        };
        (function next() {
            if (i >= FORMS.length) { done(); return; }
            saveFormToEndpoint(SETTINGS + 'set', FORMS[i++], next, true, failed);
        })();
    }

    $('#nf-btn-apply').click(function () {
        const busy = function (on) { $('#nf-apply-progress').toggleClass('fa fa-spinner fa-pulse', on); };
        busy(true);
        $('#nf-apply-result').empty();
        saveAll(function () {
            ajaxCall('/api/notifications/service/reconfigure', {}, function () {
                busy(false);
                result('#nf-apply-result', true, '{{ lang._('Saved and applied') }}');
                updateServiceControlUI('notifications');
                setTimeout(loadStatus, 2000);
            });
        }, function () {
            busy(false);
            result('#nf-apply-result', false, '{{ lang._('Please correct the highlighted fields') }}');
        });
    });

    // ------------------------------------------------------------ test sends
    $('.nf-test').click(function () {
        const btn = $(this), channel = btn.data('channel'), out = $('#nf-test-' + channel);
        btn.prop('disabled', true);
        out.removeClass('ok bad').html('<i class="fa fa-spinner fa-pulse"></i> {{ lang._('Sending...') }}');
        saveAll(function () {
            ajaxCall(TOOLS + 'test', {channel: channel}, function (r) {
                btn.prop('disabled', false);
                if (!r || !r.ok) { result(out, false, (r && r.error) || 'failed'); return; }
                const res = (r.results || {})[channel] || 'no result';
                result(out, res === 'ok', res === 'ok' ? '{{ lang._('Sent. Check that it arrived.') }}' : res);
                loadHistory();
            });
        }, function () {
            btn.prop('disabled', false);
            result(out, false, '{{ lang._('Please correct the highlighted fields') }}');
        });
    });

    // --------------------------------------------------------------- status
    function loadStatus() {
        ajaxGet(TOOLS + 'status', {}, function (r) {
            if (!r || !r.ok) { $('#nf-st-state').text((r && r.error) || 'unknown'); return; }
            const m = r.monitor || {};
            let state;
            if (r.running) { state = '<span class="text-success"><i class="fa fa-check-circle"></i> {{ lang._('Running') }}</span> <small>{{ lang._('since') }} ' + fmtTime(m.started) + '</small>'; }
            else if (r.enabled) { state = '<span class="text-danger"><i class="fa fa-exclamation-circle"></i> {{ lang._('Enabled but not running. Click Apply.') }}</span>'; }
            else { state = '<span class="text-muted"><i class="fa fa-pause-circle"></i> {{ lang._('Disabled') }}</span>'; }
            $('#nf-st-state').html(state);
            $('#nf-st-channels').html(r.channels && r.channels.length ? esc(r.channels.join(', ')) : '<span class="text-warning">{{ lang._('none enabled') }}</span>');
            $('#nf-st-sent').text(r.running ? (m.sent || 0) : '–');
            const pending = r.running ? (m.pending || 0) : null;
            $('#nf-st-pending').html(pending === null ? '&ndash;' : pending > 0
                ? '<span class="text-warning"><i class="fa fa-clock-o"></i> ' + pending + '</span>' : '0');
            const fw = (r.running && m.firmware) || null;
            let fwText = '&ndash;';
            if (fw && !fw.enabled) { fwText = '<span class="text-muted">{{ lang._('off') }}</span>'; }
            else if (fw && fw.running) { fwText = '<i class="fa fa-spinner fa-pulse"></i> {{ lang._('checking now') }}'; }
            else if (fw && fw.error) { fwText = '<span class="text-danger" title="' + esc(fw.error) + '"><i class="fa fa-times"></i> {{ lang._('failed') }}</span> <small>{{ lang._('next') }} ' + fmtTime(fw.next_check) + '</small>'; }
            else if (fw && fw.last_check) {
                fwText = (fw.updates ? '<b>' + fw.updates + ' {{ lang._('updates') }}</b>' : '{{ lang._('up to date') }}') +
                    ' <small>' + fmtTime(fw.last_check) + '</small>';
            } else if (fw) { fwText = '<small>{{ lang._('first check') }} ' + fmtTime(fw.next_check) + '</small>'; }
            $('#nf-st-firmware').html(fwText);
            $('#nf-st-version').text(r.version || '?');
            const files = (r.running && m.files) ? m.files : [];
            $('#nf-st-files').html(files.length ? files.map(function (f) {
                return '<li>' + (f.ok ? '<i class="fa fa-check text-success"></i> ' : '<i class="fa fa-times text-danger"></i> ') +
                    '<code>' + esc(f.path) + '</code>' + (f.ok ? '' : ' <small class="text-danger">' + esc(f.error || 'not readable') + '</small>') + '</li>';
            }).join('') : '<li class="text-muted">{{ lang._('Not running') }}</li>');
            const errors = [];
            if (r.running && m.gateway_error) { errors.push('{{ lang._('Gateway status unavailable') }}: ' + m.gateway_error); }
            $.each((r.running && m.rule_errors) || {}, function (k, v) { errors.push('{{ lang._('Rule') }} "' + k + '": ' + v); });
            $('#nf-st-errors').html(errors.map(esc).join('<br/>'));
        });
    }

    // ------------------------------------------------------- plugin updates
    function checkPlugin() {
        const out = $('#nf-update-result');
        out.removeClass('ok bad').html('<i class="fa fa-spinner fa-pulse"></i>');
        ajaxGet(TOOLS + 'plugin_check', {}, function (r) {
            if (!r || !r.ok) { result(out, false, (r && r.error) || 'failed'); return; }
            if (!r.available) { result(out, true, '{{ lang._('Up to date') }}'); return; }
            if (r.pkg_managed) {
                out.removeClass('ok bad').html('<b>' + esc(r.latest) + '</b> {{ lang._('available: update under System > Firmware > Plugins') }}');
                return;
            }
            out.removeClass('ok bad').html('<b>' + esc(r.latest) + '</b> {{ lang._('available') }} <button class="btn btn-xs btn-primary" id="nf-btn-update" type="button">{{ lang._('Update now') }}</button>');
            $('#nf-btn-update').click(function () {
                ajaxCall(TOOLS + 'plugin_update', {}, function (u) {
                    result(out, !!(u && u.ok), (u && (u.message || u.error)) || 'failed');
                });
            });
        });
    }
    $('#nf-btn-update-check').click(checkPlugin);

    // -------------------------------------------------------------- history
    function loadHistory() {
        ajaxGet(TOOLS + 'history', {limit: 300}, function (r) {
            const body = $('#nf-history tbody');
            if (!r || !r.ok) { body.html('<tr><td colspan="4" class="text-danger">' + esc((r && r.error) || 'failed') + '</td></tr>'); return; }
            if (!r.history.length) { body.html('<tr><td colspan="4" class="text-muted">{{ lang._('No notifications yet.') }}</td></tr>'); return; }
            body.html(r.history.map(function (h) {
                const res = $.map(h.results || {}, function (v, k) {
                    if (v === 'ok') { return '<span class="text-success"><i class="fa fa-check"></i> ' + esc(k) + '</span>'; }
                    if (v.indexOf('ok ') === 0) {
                        return '<span class="text-success" title="' + esc(v) + '"><i class="fa fa-check"></i> ' + esc(k) + ' <small>' + esc(v.slice(3).replace(/[()]/g, '')) + '</small></span>';
                    }
                    if (v.indexOf('retrying: ') === 0) {
                        return '<span class="text-warning" title="' + esc(v) + '"><i class="fa fa-clock-o"></i> ' + esc(k) + ': {{ lang._('waiting to retry') }}</span>';
                    }
                    return '<span class="text-danger" title="' + esc(v) + '"><i class="fa fa-times"></i> ' + esc(k) + ': ' + esc(v.replace(/^error: /, '').slice(0, 80)) + '</span>';
                });
                return '<tr><td>' + fmtTime(h.time) + '</td>' +
                    '<td><span class="label nf-sev ' + (SEV_CLASS[h.severity] || 'label-default') + '">' + esc(h.severity) + '</span></td>' +
                    '<td><b>' + esc(h.title) + '</b><div class="nf-msg">' + esc(h.message) + '</div></td>' +
                    '<td class="nf-res">' + (res.length ? res.join('<br/>') : '<span class="text-muted">{{ lang._('no channel matched') }}</span>') + '</td></tr>';
            }).join(''));
        });
    }
    $('#nf-btn-history').click(loadHistory);
    $('#nf-btn-clear').click(function () {
        BootstrapDialog.confirm({
            title: '{{ lang._('Clear history') }}',
            message: '{{ lang._('Remove all entries from the notification history?') }}',
            type: BootstrapDialog.TYPE_WARNING,
            btnOKLabel: '{{ lang._('Clear') }}',
            callback: function (yes) { if (yes) { ajaxCall(TOOLS + 'clear_history', {}, loadHistory); } }
        });
    });

    // ---------------------------------------------------------------- rules
    $('#grid-rules').UIBootgrid({
        search: SETTINGS + 'search_rule',
        get: SETTINGS + 'get_rule/',
        set: SETTINGS + 'set_rule/',
        add: SETTINGS + 'add_rule/',
        del: SETTINGS + 'del_rule/',
        toggle: SETTINGS + 'toggle_rule/'
    });

    // ----------------------------------------------------------------- tabs
    $('a[data-toggle="tab"]').on('shown.bs.tab', function (e) {
        const t = $(e.target).attr('href');
        if (t === '#tab-history') { loadHistory(); }
        if (t === '#tab-general') { loadStatus(); }
        $('#nf-apply-bar').toggle(t !== '#tab-history' && t !== '#tab-rules');
        if (window.history && history.replaceState) { history.replaceState(null, '', t); }
    });
    if (window.location.hash && $('a[href="' + window.location.hash + '"]').length) {
        $('a[href="' + window.location.hash + '"]').tab('show');
    }

    loadSettings();
    loadStatus();
    updateServiceControlUI('notifications');
    setInterval(function () {
        if (document.hidden) { return; }
        if ($('#tab-general').hasClass('active')) { loadStatus(); }
        if ($('#tab-history').hasClass('active')) { loadHistory(); }
    }, 15000);
});
</script>
