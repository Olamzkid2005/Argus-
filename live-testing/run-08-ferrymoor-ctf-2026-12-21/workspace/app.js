/* Ferrymoor Partners client: account forms, holiday search, partner directory. */
(function () {
  var routes = {
    accounts: '/api/v1/accounts',
    sessions: '/api/v1/sessions',
    me: '/api/v1/me',
    holidays: '/api/v1/holidays',
    partners: '/api/v1/partners',
    apply: '/api/v1/partners/apply',
    tokens: '/api/partner/v2/tokens',
    quotes: '/api/partner/v2/quotes',
    bookings: '/api/partner/v2/bookings',
    messages: '/api/partner/v2/messages',
    profile: '/api/partner/v2/profile',
    status: '/api/v1/status'
  };

  function json(method, path, body) {
    var opts = {method: method, headers: {'Accept': 'application/json'}};
    if (body) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (r) {
      return r.json().then(function (data) { return {status: r.status, data: data}; });
    });
  }

  function bindForm(id, builder) {
    var form = document.getElementById(id);
    if (!form) return;
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var payload = builder(form);
      json(form.method.toUpperCase() === 'GET' ? 'GET' : 'POST',
           form.getAttribute('action'),
           form.method.toUpperCase() === 'GET' ? null : payload)
        .then(function (res) {
          if (res.status === 201 || res.status === 200) {
            if (res.data.token) sessionStorage.setItem('fm_token', res.data.token);
            window.location = '/app';
          } else {
            alert((res.data && res.data.error) || 'request failed');
          }
        });
    });
  }

  bindForm('signup', function (form) {
    return {name: form.name.value, email: form.email.value, password: form.password.value};
  });
  bindForm('login', function (form) {
    return {email: form.email.value, password: form.password.value};
  });

  var apply = document.getElementById('apply');
  if (apply) {
    apply.addEventListener('submit', function (ev) {
      ev.preventDefault();
      json('POST', routes.apply, {agency: apply.agency.value, city: apply.city.value})
        .then(function (res) {
          alert(res.status < 300 ? ('Partner ' + res.data.partner.id) : (res.data.error || 'failed'));
        });
    });
  }

  var dir = document.getElementById('directory');
  if (dir) {
    json('GET', routes.partners).then(function (res) {
      if (!res.data.partners) { dir.textContent = 'Directory unavailable.'; return; }
      dir.innerHTML = '<ul>' + res.data.partners.map(function (p) {
        return '<li>' + p.name + ' - ' + p.city + '</li>';
      }).join('') + '</ul>';
    });
  }
})();
