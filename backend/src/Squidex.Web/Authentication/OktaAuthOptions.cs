// ==========================================================================
//  Squidex Headless CMS
// ==========================================================================
//  Copyright (c) Squidex UG (haftungsbeschraenkt)
//  All rights reserved. Licensed under the MIT license.
// ==========================================================================

namespace Squidex.Config.Authentication;

public sealed class OktaAuthOptions
{
    public bool Enabled { get; set; }

    public string Authority { get; set; }

    public string Audience { get; set; }

    public string[] Audiences { get; set; }

    public string GroupClaim { get; set; } = "groups";

    public string GroupPrefix { get; set; } = "squidex:";

    public IReadOnlyList<string> GetAudiences()
    {
        if (Audiences?.Length > 0)
        {
            return Audiences.Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
        }

        if (!string.IsNullOrWhiteSpace(Audience))
        {
            return [Audience];
        }

        return Array.Empty<string>();
    }
}
