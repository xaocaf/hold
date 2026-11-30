$(function () {
    'use strict';

    var token = $('meta[name="hold-token"]').attr('content');
    $.ajaxSetup({ headers: { 'X-Hold-Token': token } });

    var MIN_LEN = 12;
    var TICKS = 60;
    var app = $('#app');
    var selected = false;
    var poller = null;

    // tick ring around the dial
    var ns = 'http://www.w3.org/2000/svg';
    var ring = document.getElementById('ring');
    for (var i = 0; i < TICKS; i++) {
        var a = (i / TICKS) * 2 * Math.PI - Math.PI / 2;
        var line = document.createElementNS(ns, 'line');
        line.setAttribute('x1', 100 + 82 * Math.cos(a));
        line.setAttribute('y1', 100 + 82 * Math.sin(a));
        line.setAttribute('x2', 100 + 94 * Math.cos(a));
        line.setAttribute('y2', 100 + 94 * Math.sin(a));
        ring.appendChild(line);
    }
    var ticks = $(ring).find('line');

    function setRing(fraction, lead) {
        var lit = Math.round(fraction * TICKS);
        ticks.each(function (n) {
            $(this).toggleClass('lit', n < lit).toggleClass('lead', !!lead && n === lit - 1 && lit < TICKS);
        });
    }

    function mode() { return app.attr('data-mode'); }
    function verb() { return mode(); }
    function state(s) { app.attr('data-state', s); }
    function busy() { return app.attr('data-state') === 'working'; }

    // always .text(), never .html()
    function say(text, pct) {
        $('#msg').text(text);
        $('#pct').text(pct || '');
    }

    function details(lines) {
        var list = $('#details').empty();
        (lines || []).slice(0, 20).forEach(function (line) {
            list.append($('<li></li>').text(line));
        });
    }

    function lock(on) {
        $('#slot, #dial, #password, #confirm, #eye').prop('disabled', on);
        refresh();
    }

    function refresh() {
        $('#go').text(verb() + ' folder').prop('disabled', !selected || busy());
    }

    function showFolder(name, sub) {
        $('#folder-name').text(name);
        $('#folder-sub').text(sub || '');
    }

    function reset() {
        selected = false;
        state('idle');
        showFolder('choose a folder', 'or drag one here');
        setRing(0);
        details([]);
        say('choose a folder to start.');
        refresh();
    }

    function fail(xhr) {
        clearInterval(poller);
        lock(false);
        state('error');
        say(xhr && xhr.status === 403 ? 'request rejected. restart hold.' : 'lost contact with hold. restart it and try again.');
    }

    function chosen(r) {
        if (r.status === 'error') {
            state(selected ? 'ready' : 'idle');
            return say(r.output);
        }
        if (r.status !== 'success') return;
        selected = true;
        state('ready');
        showFolder(r.name, 'click to choose another');
        setRing(0);
        details([]);
        say('ready to ' + mode() + '.');
        refresh();
        $('#password').trigger('focus');
    }

    $('#slot').on('click', function () {
        if (busy()) return;
        $.ajax({ url: '/upload', method: 'POST' }).done(chosen).fail(fail);
    });

    // the real path comes from python (pywebview), this only handles the visuals
    var depth = 0;
    function dragging(on) { app.toggleClass('dragging', on); }
    $(document).on('dragenter', function (e) {
        e.preventDefault();
        depth++;
        if (!busy()) dragging(true);
    }).on('dragover', function (e) {
        e.preventDefault();
        e.originalEvent.dataTransfer.dropEffect = busy() ? 'none' : 'copy';
    }).on('dragleave', function () {
        depth = Math.max(0, depth - 1);
        if (!depth) dragging(false);
    }).on('drop', function (e) {
        e.preventDefault();
        depth = 0;
        dragging(false);
    });
    window.holdDropped = chosen;

    $('#dial').on('click', function () {
        if (busy()) return;
        app.attr('data-mode', mode() === 'encrypt' ? 'decrypt' : 'encrypt');
        $('#confirm').val('');
        if (app.attr('data-state') !== 'idle') {
            state(selected ? 'ready' : 'idle');
            setRing(0);
            details([]);
            say(selected ? 'ready to ' + mode() + '.' : 'choose a folder to start.');
        }
        refresh();
    });

    $('#eye').on('click', function () {
        var show = $(this).attr('aria-pressed') !== 'true';
        $(this).attr('aria-pressed', show).attr('aria-label', show ? 'hide password' : 'show password');
        $('#password, #confirm').attr('type', show ? 'text' : 'password');
    });

    $('#password, #confirm').on('keydown', function (event) {
        if (event.key === 'Enter') {
            event.preventDefault();
            start();
        }
    });
    $('#go').on('click', start);

    // the webview must never navigate away, so python opens the link in the system browser
    $('#dev').on('click', function (event) {
        event.preventDefault();
        $.ajax({ url: '/dev', method: 'POST' });
    });

    function start() {
        if (busy()) return;
        var encrypting = mode() === 'encrypt';
        var password = $('#password').val().trim();
        var confirm = $('#confirm').val().trim();

        if (!selected) return say('choose a folder first.');
        if (encrypting && password.length < MIN_LEN) return say('use at least ' + MIN_LEN + ' characters for the password.');
        if (!encrypting && !password) return say('enter the password.');
        if (encrypting && confirm !== password) {
            $('#confirm').trigger('focus');
            return say(confirm ? "the passwords don't match." : 'type the password again to confirm it.');
        }

        details([]);
        setRing(0);
        state('working');
        lock(true);
        say('preparing…');
        $.ajax({
            url: '/process',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({ mode: mode(), key: password, confirm: encrypting ? confirm : '' })
        }).done(function (r) {
            if (r.status !== 'started') return finish(r);
            poller = setInterval(poll, 200);
        }).fail(fail);
    }

    function poll() {
        $.ajax({ url: '/status', method: 'POST' }).done(function (r) {
            if (r.progress) showProgress(r.progress);
            if (r.result) finish(r.result);
        }).fail(fail);
    }

    function showProgress(p) {
        var pct = Math.floor(p.fraction * 100) + '%';
        setRing(p.fraction, true);
        if (p.phase === 'files' && p.files_total) {
            say(verb() + 'ing file ' + Math.min(p.files_done + 1, p.files_total) + ' of ' + p.files_total, pct);
        } else if (p.phase === 'folders' && p.folders_total) {
            var what = mode() === 'encrypt' ? 'hiding' : 'restoring';
            say(what + ' folder names, ' + Math.min(p.folders_done + 1, p.folders_total) + ' of ' + p.folders_total, pct);
        } else if (p.phase === 'preparing') {
            say(mode() === 'encrypt' ? 'preparing…' : 'checking the password…');
        }
    }

    function finish(r) {
        clearInterval(poller);
        lock(false);
        details([].concat(r.errors || [], r.warnings || [], r.skipped || []));

        if (r.status === 'success') {
            state('done');
            setRing(1);
            say(r.output, '100%');
            showFolder($('#folder-name').text(), verb() + 'ed');
            $('#password, #confirm').val('');
            selected = false;
        } else if (r.status === 'empty') {
            state('ready');
            setRing(0);
            say(r.output);
        } else {
            state('error');
            say(r.output);
        }
        refresh();
    }

    reset();
});
