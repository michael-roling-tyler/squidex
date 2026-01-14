// ==========================================================================
//  Squidex Headless CMS
// ==========================================================================
//  Copyright (c) Squidex UG (haftungsbeschraenkt)
//  All rights reserved. Licensed under the MIT license.
// ==========================================================================

using Microsoft.Extensions.Options;
using Squidex.Domain.Apps.Core.Apps;
using Squidex.Infrastructure.Security;
using Squidex.Shared;

namespace Squidex.Config.Authentication;

public sealed class OktaPermissionMapper(IOptions<OktaAuthOptions> options)
{
    private const string GlobalGroup = "global";
    private const string AdminRole = "admin";

    public PermissionSet MapPermissions(IEnumerable<string> groups)
    {
        if (groups == null)
        {
            return PermissionSet.Empty;
        }

        var prefix = NormalizePrefix(options.Value.GroupPrefix);
        var permissions = new HashSet<Permission>();

        foreach (var group in groups)
        {
            if (string.IsNullOrWhiteSpace(group))
            {
                continue;
            }

            if (!group.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var remainder = group[prefix.Length..];

            if (!TryParseGroup(remainder, out var app, out var role))
            {
                continue;
            }

            if (app.Equals(GlobalGroup, StringComparison.OrdinalIgnoreCase) &&
                role.Equals(AdminRole, StringComparison.OrdinalIgnoreCase))
            {
                permissions.Add(new Permission(PermissionIds.Admin));
                permissions.Add(PermissionIds.ForApp(PermissionIds.AppAdmin, Permission.Any));
                continue;
            }

            if (TryResolveRole(role, out var roleName) &&
                Roles.Defaults.TryGetValue(roleName, out var roleDefinition))
            {
                foreach (var permission in roleDefinition.ForApp(app).Permissions)
                {
                    permissions.Add(permission);
                }
            }
        }

        return new PermissionSet(permissions);
    }

    private static string NormalizePrefix(string prefix)
    {
        if (string.IsNullOrWhiteSpace(prefix))
        {
            return "squidex:";
        }

        prefix = prefix.Trim();

        if (!prefix.EndsWith(":", StringComparison.Ordinal))
        {
            prefix = $"{prefix}:";
        }

        return prefix;
    }

    private static bool TryParseGroup(string group, out string app, out string role)
    {
        app = string.Empty;
        role = string.Empty;

        var parts = group.Split(':', 2, StringSplitOptions.RemoveEmptyEntries);

        if (parts.Length != 2)
        {
            return false;
        }

        app = parts[0].Trim();
        role = parts[1].Trim();

        return !string.IsNullOrWhiteSpace(app) && !string.IsNullOrWhiteSpace(role);
    }

    private static bool TryResolveRole(string role, out string roleName)
    {
        roleName = role.ToLowerInvariant() switch
        {
            "owner" => Role.Owner,
            "admin" => Role.Owner,
            "editor" => Role.Editor,
            "developer" => Role.Developer,
            "reader" => Role.Reader,
            _ => string.Empty,
        };

        return !string.IsNullOrWhiteSpace(roleName);
    }
}
