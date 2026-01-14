// ==========================================================================
//  Squidex Headless CMS
// ==========================================================================
//  Copyright (c) Squidex UG (haftungsbeschraenkt)
//  All rights reserved. Licensed under the MIT license.
// ==========================================================================

using System.IdentityModel.Tokens.Jwt;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using OpenIddict.Validation.AspNetCore;
using Squidex.Hosting;
using Squidex.Web;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Squidex.Config.Authentication;

public static class IdentityServerServices
{
    public static AuthenticationBuilder AddSquidexIdentityServerAuthentication(this AuthenticationBuilder authBuilder, MyIdentityOptions identityOptions, IConfiguration config)
    {
        var useCustomAuthorityUrl = !string.IsNullOrWhiteSpace(identityOptions.AuthorityUrl);
        var oktaOptions = config.GetSection("auth:okta").Get<OktaAuthOptions>() ?? new OktaAuthOptions();

        if (useCustomAuthorityUrl)
        {
            const string ExternalIdentityServerSchema = nameof(ExternalIdentityServerSchema);

            authBuilder.AddOpenIdConnect(ExternalIdentityServerSchema, options =>
            {
                options.Authority = identityOptions.AuthorityUrl;
                options.Scope.Add(Scopes.Email);
                options.Scope.Add(Scopes.Profile);
                options.Scope.Add(Constants.ScopePermissions);
                options.Scope.Add(Constants.ScopeApi);
            });

            authBuilder.AddPolicyScheme(Constants.ApiSecurityScheme, Constants.ApiSecurityScheme, options =>
            {
                options.ForwardDefaultSelector = context =>
                    ResolveApiScheme(context, oktaOptions, ExternalIdentityServerSchema);
            });
        }
        else
        {
            authBuilder.AddPolicyScheme(Constants.ApiSecurityScheme, Constants.ApiSecurityScheme, options =>
            {
                options.ForwardDefaultSelector = context =>
                    ResolveApiScheme(context, oktaOptions, OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
            });
        }

        authBuilder.AddOpenIdConnect();

        authBuilder.Services.AddOptions<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme)
            .Configure<IUrlGenerator>((options, urlGenerator) =>
            {
                if (!string.IsNullOrWhiteSpace(identityOptions.AuthorityUrl))
                {
                    options.Authority = identityOptions.AuthorityUrl;
                }
                else
                {
                    options.Authority = urlGenerator.BuildUrl(Constants.PrefixIdentityServer, false);
                }

                options.ClientId = Constants.ClientInternalId;
                options.ClientSecret = Constants.ClientInternalSecret;
                options.CallbackPath = "/signin-internal";
                options.RequireHttpsMetadata = identityOptions.RequiresHttps;
                options.SaveTokens = true;
                options.Scope.Add(Scopes.Email);
                options.Scope.Add(Scopes.Profile);
                options.Scope.Add(Constants.ScopePermissions);
                options.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            });

        return authBuilder;
    }

    private static string ResolveApiScheme(HttpContext context, OktaAuthOptions oktaOptions, string defaultScheme)
    {
        if (oktaOptions.Enabled && IsOktaToken(context, oktaOptions))
        {
            return OktaAuthenticationDefaults.AuthenticationScheme;
        }

        return defaultScheme;
    }

    private static bool IsOktaToken(HttpContext context, OktaAuthOptions oktaOptions)
    {
        if (string.IsNullOrWhiteSpace(oktaOptions.Authority))
        {
            return false;
        }

        var token = GetBearerToken(context);

        if (string.IsNullOrWhiteSpace(token))
        {
            return false;
        }

        var handler = new JwtSecurityTokenHandler();

        if (!handler.CanReadToken(token))
        {
            return false;
        }

        var jwt = handler.ReadJwtToken(token);

        if (string.IsNullOrWhiteSpace(jwt.Issuer))
        {
            return false;
        }

        return string.Equals(NormalizeIssuer(jwt.Issuer), NormalizeIssuer(oktaOptions.Authority), StringComparison.OrdinalIgnoreCase);
    }

    private static string? GetBearerToken(HttpContext context)
    {
        var authorization = context.Request.Headers.Authorization.ToString();

        if (authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return authorization["Bearer ".Length..].Trim();
        }

        return null;
    }

    private static string NormalizeIssuer(string issuer)
    {
        return issuer.Trim().TrimEnd('/');
    }
}
