// ==========================================================================
//  Squidex Headless CMS
// ==========================================================================
//  Copyright (c) Squidex UG (haftungsbeschraenkt)
//  All rights reserved. Licensed under the MIT license.
// ==========================================================================

using Microsoft.Extensions.Options;
using Squidex.Config.Authentication;
using Squidex.Infrastructure.Security;
using Squidex.Shared;

namespace Squidex.Config.Authentication;

public class OktaPermissionMapperTests
{
    private static OktaPermissionMapper CreateSut(string? prefix = null)
    {
        var options = new OktaAuthOptions
        {
            GroupPrefix = prefix ?? "squidex:",
        };

        return new OktaPermissionMapper(Options.Create(options));
    }

    [Fact]
    public void Should_map_app_group_to_permissions()
    {
        var sut = CreateSut();

        var permissions = sut.MapPermissions(["squidex:my-app:editor"]);

        var expected = PermissionIds.ForApp(PermissionIds.AppContents, "my-app", Permission.Any);

        Assert.True(permissions.Includes(expected));
        Assert.DoesNotContain(permissions, permission => permission.Id == PermissionIds.Admin);
    }

    [Fact]
    public void Should_map_global_admin_group_to_admin_permissions()
    {
        var sut = CreateSut();

        var permissions = sut.MapPermissions(["squidex:global:admin"]);

        Assert.Contains(permissions, permission => permission.Id == PermissionIds.Admin);
        Assert.Contains(permissions, permission => permission.Id == PermissionIds.ForApp(PermissionIds.AppAdmin, Permission.Any).Id);
    }

    [Fact]
    public void Should_ignore_groups_with_wrong_prefix()
    {
        var sut = CreateSut();

        var permissions = sut.MapPermissions(["other:my-app:editor"]);

        Assert.Empty(permissions);
    }

    [Fact]
    public void Should_support_custom_prefix()
    {
        var sut = CreateSut("custom");

        var permissions = sut.MapPermissions(["custom:my-app:reader"]);

        var expected = PermissionIds.ForApp(PermissionIds.AppContentsRead, "my-app", Permission.Any);

        Assert.True(permissions.Includes(expected));
    }
}
