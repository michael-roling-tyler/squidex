// ==========================================================================
//  Squidex Headless CMS
// ==========================================================================
//  Copyright (c) Squidex UG (haftungsbeschraenkt)
//  All rights reserved. Licensed under the MIT license.
// ==========================================================================

using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using Squidex.Config.Authentication;
using Squidex.Shared;
using Squidex.Shared.Identity;

namespace Squidex.Web.Pipeline;

public sealed class ApiPermissionUnifier(
    IOptions<OktaAuthOptions> oktaOptions,
    OktaPermissionMapper oktaPermissionMapper) : IClaimsTransformation
{
    private const string AdministratorRole = "ADMINISTRATOR";

    public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        var identity = principal.Identities.First();

        if (string.Equals(identity.FindFirst(identity.RoleClaimType)?.Value, AdministratorRole, StringComparison.OrdinalIgnoreCase))
        {
            identity.AddClaim(new Claim(SquidexClaimTypes.Permissions, PermissionIds.Admin));
        }

        AddOktaPermissions(principal, oktaOptions.Value, oktaPermissionMapper);

        return Task.FromResult(principal);
    }

    private static void AddOktaPermissions(ClaimsPrincipal principal, OktaAuthOptions options, OktaPermissionMapper mapper)
    {
        if (!options.Enabled)
        {
            return;
        }

        var identity = principal.Identities.FirstOrDefault(x =>
            string.Equals(x.AuthenticationType, OktaAuthenticationDefaults.AuthenticationScheme, StringComparison.Ordinal));

        if (identity == null)
        {
            return;
        }

        var groupClaimType = string.IsNullOrWhiteSpace(options.GroupClaim) ? "groups" : options.GroupClaim;
        var groups = identity.FindAll(groupClaimType).Select(x => x.Value).ToList();

        if (groups.Count == 0)
        {
            return;
        }

        var permissions = mapper.MapPermissions(groups);

        if (!permissions.Any())
        {
            return;
        }

        var existing = new HashSet<string>(
            identity.FindAll(SquidexClaimTypes.Permissions).Select(x => x.Value),
            StringComparer.OrdinalIgnoreCase);

        foreach (var permission in permissions)
        {
            if (existing.Add(permission.Id))
            {
                identity.AddClaim(new Claim(SquidexClaimTypes.Permissions, permission.Id));
            }
        }
    }
}
