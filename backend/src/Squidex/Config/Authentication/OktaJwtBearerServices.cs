// ==========================================================================
//  Squidex Headless CMS
// ==========================================================================
//  Copyright (c) Squidex UG (haftungsbeschraenkt)
//  All rights reserved. Licensed under the MIT license.
// ==========================================================================

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace Squidex.Config.Authentication;

public static class OktaJwtBearerServices
{
    public static AuthenticationBuilder AddSquidexOktaJwtAuthentication(this AuthenticationBuilder authBuilder, OktaAuthOptions options)
    {
        if (!options.Enabled)
        {
            return authBuilder;
        }

        authBuilder.AddJwtBearer(OktaAuthenticationDefaults.AuthenticationScheme, jwtOptions =>
        {
            jwtOptions.Authority = options.Authority;
            jwtOptions.MapInboundClaims = false;

            var audiences = options.GetAudiences();

            if (audiences.Count == 1)
            {
                jwtOptions.Audience = audiences[0];
            }

            jwtOptions.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ClockSkew = TimeSpan.FromMinutes(2),
                ValidAudiences = audiences.Count > 1 ? audiences : null,
            };
        });

        return authBuilder;
    }
}
