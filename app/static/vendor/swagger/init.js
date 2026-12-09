// Starts Swagger UI - as a separate file because the Content-Security-Policy forbids inline scripts.
window.addEventListener('DOMContentLoaded', function () {
  window.ui = SwaggerUIBundle({
    url: '/api/openapi.json', dom_id: '#swagger-ui', deepLinking: true, displayRequestDuration: true,
    // no persistAuthorization: API keys do not belong in localStorage
    // CSRF header for "Try it out" with the browser session; redundant with an API key (Authorize) but harmless
    requestInterceptor: function (req) { req.headers['X-Proxavium'] = '1'; return req; }
  });
});
