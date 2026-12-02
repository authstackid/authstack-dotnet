using System.Globalization;
using System.Xml;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Saml;

/// <summary>Which side of a SAML setup to fix, and what to change: one line for each refused or unanswered
/// attempt, from the facts the record kept and from the provider's other attempts.</summary>
/// <remarks>
/// A line reads the facts of its own attempt, and the provider's other attempts where one alone can't
/// tell: whether any request came back, whether anyone got through, whether the same request was answered
/// before. The most common IdP-side mistakes end on the IdP's own error page, so the app never hears back:
/// a request with no answer is a fact of its own, worked out here when the record is read.
/// </remarks>
internal static class SamlAttemptRules
{
    /// <summary>An attempt as the admin area shows it: how it ended, and the line that explains it.</summary>
    /// <param name="Attempt">The attempt as recorded.</param>
    /// <param name="Outcome">Its outcome, <see cref="SamlOutcomes.Unanswered"/> and
    /// <see cref="SamlOutcomes.Pending"/> included.</param>
    /// <param name="Reason">The setup reason of a <c>provider_setup_error</c>.</param>
    /// <param name="Line">The side and the fix; null for an attempt that went as it should.</param>
    internal sealed record Explained(SamlAttempt Attempt, string Outcome, string? Reason, SamlLine? Line)
    {
        /// <summary>When the attempt last moved: its answer, or its start.</summary>
        internal string LastAt => Attempt.Answer?.At ?? Attempt.StartedAt ?? string.Empty;
    }

    /// <summary>Explains every attempt of one provider, newest first.</summary>
    /// <param name="attempts">The provider's ring.</param>
    /// <param name="provider">The provider, for the values a line names.</param>
    /// <param name="now">The time the record is read, which tells an unanswered request from a pending one.</param>
    internal static IReadOnlyList<Explained> Explain(
        IReadOnlyList<SamlAttempt> attempts, SamlProvider provider, DateTimeOffset now)
    {
        var context = new Context(attempts, provider);
        return attempts
            .Select(attempt => Explain(attempt, context, now))
            .OrderByDescending(e => Time(e.LastAt) ?? DateTimeOffset.MinValue)
            .ToList();
    }

    /// <summary>How many attempts ended each way, the most common first.</summary>
    internal static IReadOnlyList<(string Outcome, string? Reason, int Count)> Count(IReadOnlyList<Explained> explained) =>
        explained
            .GroupBy(e => (e.Outcome, e.Reason))
            .Select(g => (g.Key.Outcome, g.Key.Reason, g.Count()))
            .OrderByDescending(c => c.Item3)
            .ThenBy(c => c.Outcome, StringComparer.Ordinal)
            .ToList();

    private static Explained Explain(SamlAttempt attempt, Context context, DateTimeOffset now)
    {
        if (attempt.Answer is not { } answer)
        {
            var started = Time(attempt.StartedAt);
            if (started is not null && now - started < SamlOutcomes.AnswerWindow)
                return new Explained(attempt, SamlOutcomes.Pending, null, null);
            return new Explained(attempt, SamlOutcomes.Unanswered, null, Unanswered(attempt, context));
        }

        return new Explained(attempt, answer.Outcome, answer.Reason, Line(attempt, answer, context));
    }

    private static SamlLine Unanswered(SamlAttempt attempt, Context context) =>
        context.AnyStartAnswered
            ? new SamlLine(
                "some_unanswered", SamlSides.Idp,
                "Other sign-ins came back, this one didn't: the person isn't assigned to the app at the IdP, or " +
                "gave up on its sign-in page.")
            : new SamlLine(
                "no_answers", SamlSides.Idp,
                "No request comes back. The IdP showed the person its own error page, whose text names the cause " +
                "(Entra: an AADSTS code). At the IdP, check that an app with entity ID " +
                $"{context.Provider.SpEntityId} exists, that its callback (Okta: Single sign-on URL; Entra: Reply " +
                $"URL) includes {attempt.CallbackUrl}, and that the person is assigned to the app.");

    private static SamlLine? Line(SamlAttempt attempt, SamlAnswer answer, Context context)
    {
        var facts = answer.Facts;
        return answer.Outcome switch
        {
            SamlOutcomes.SignedIn or SamlOutcomes.Registration or SamlOutcomes.Restarted => null,
            AuthStackErrorCodes.ProviderSetupError => SetupLine(attempt, answer, context),
            AuthStackErrorCodes.EmailUnverified => context.AnySignedIn
                ? new SamlLine(
                    "domain_one_person", SamlSides.Neither,
                    $"This person's address is in {facts.EmailDomain ?? "no domain"}, which isn't one of the " +
                    "company's domains in EmailDomains, as for a guest account. Others sign in.")
                : new SamlLine(
                    "domain_everyone", SamlSides.Sp,
                    $"No sign-in gets through, and {facts.EmailDomain ?? "the address's domain"} isn't in " +
                    "EmailDomains. Add it to EmailDomains, if it belongs to that company."),
            AuthStackErrorCodes.StateReplayed => RequestNotFound(attempt, answer, context),
            AuthStackErrorCodes.CsrfMissing => new SamlLine(
                "csrf_missing", SamlSides.Sp,
                "The sign-in's cookie didn't come back with the answer: the app isn't served over HTTPS (the " +
                "cookie is Secure), or the sign-in started on another host than the callback's site, such as www " +
                "against the bare domain."),
            AuthStackErrorCodes.CsrfInvalid => new SamlLine(
                "csrf_invalid", SamlSides.Neither,
                "The answer came with the cookie of another sign-in in the same browser. Trying again works."),
            AuthStackErrorCodes.UserLocked => new SamlLine(
                "user_locked", SamlSides.Neither, "The account is locked in the admin area."),
            AuthStackErrorCodes.TokenInvalid => new SamlLine(
                "unreadable", SamlSides.Neither,
                "The post wasn't a SAML response the app reads: malformed, more than one assertion, or no bearer " +
                "confirmation. The log names what was wrong; SAML-tracer shows what the IdP sent."),
            SamlOutcomes.MetadataUnavailable => new SamlLine(
                "metadata_unavailable", SamlSides.Sp,
                $"The IdP's metadata couldn't be fetched from {context.Provider.Entry.MetadataUrl}. Check the URL, " +
                "and that the app can reach it. The log has the error."),
            AuthStackErrorCodes.ProviderDenied or AuthStackErrorCodes.ProviderError when facts.Encrypted => new SamlLine(
                "encrypted", SamlSides.Idp,
                "The IdP encrypts the assertion, which AuthStack doesn't read. Turn assertion encryption off at the IdP."),
            AuthStackErrorCodes.ProviderDenied or AuthStackErrorCodes.ProviderError when facts.Status is not null => new SamlLine(
                "idp_status", SamlSides.Idp,
                $"The IdP answered {facts.Status}" + (facts.SubStatus is null ? "" : $" / {facts.SubStatus}") +
                (facts.StatusMessage is null ? "." : $": {facts.StatusMessage}")),
            _ => new SamlLine(
                "unexplained", SamlSides.Neither, "No rule explains this outcome. The log has the details."),
        };
    }

    private static SamlLine SetupLine(SamlAttempt attempt, SamlAnswer answer, Context context)
    {
        var facts = answer.Facts;
        var provider = context.Provider;
        switch (answer.Reason)
        {
            case ProviderSetupReasons.Audience:
                return new SamlLine(
                    "audience", SamlSides.Both,
                    $"The IdP sent audience {List(facts.Audiences)}, the app expects {provider.SpEntityId}. Set the " +
                    $"IdP's audience (Okta: Audience URI; Entra: Identifier) to {provider.SpEntityId}, or change " +
                    "SpEntityId if the IdP's value is the one meant.");
            case ProviderSetupReasons.Recipient:
                return RecipientLine(attempt, facts);
            case ProviderSetupReasons.Issuer:
                return new SamlLine(
                    "issuer", SamlSides.Sp,
                    $"The answer was issued by {facts.Issuer ?? "no issuer"}, the app trusts " +
                    $"{facts.ExpectedIssuer}: MetadataUrl or IdpEntityId points at another IdP app or tenant.");
            case ProviderSetupReasons.Signature:
                return SignatureLine(facts);
            case ProviderSetupReasons.Clock:
                return new SamlLine("clock", SamlSides.Deployment, ClockText(answer));
            case ProviderSetupReasons.NameId:
                return new SamlLine(
                    "name_id", SamlSides.Both,
                    "The answer names no address" +
                    (facts.SubStatus == "InvalidNameIDPolicy"
                        ? ": the IdP refused the NameID format asked for"
                        : $": NameID format {facts.NameIdFormat ?? "none"}, attributes {List(facts.AttributeNames)}") +
                    ". Set the IdP to send the EmailAddress format or an email attribute, or change NameIdFormat.");
            case ProviderSetupReasons.Request:
                return new SamlLine(
                    "idp_initiated_only", SamlSides.Idp,
                    "The IdP answers without InResponseTo while a request is pending: it is set for IdP-initiated " +
                    "sign-in only and ignores the app's requests. Set it to answer them.");
            default:
                return new SamlLine("unexplained", SamlSides.Neither, "No rule explains this outcome. The log has the details.");
        }
    }

    /// <summary>The Destination is checked first. One that differs from the callback the post reached means
    /// the app's idea of its own address is wrong. One that matches it proves that address right, so a
    /// Recipient that differs is the IdP's own setting.</summary>
    private static SamlLine RecipientLine(SamlAttempt attempt, SamlFacts facts)
    {
        var expected = attempt.CallbackUrl;
        if (facts.Destination is { } destination && !SameUrl(destination, expected))
            return OwnAddress(destination);
        if (facts.Destination is not null)
            return new SamlLine(
                "recipient_idp", SamlSides.Idp,
                $"The response is addressed to {expected}, but its assertion names the recipient " +
                $"{facts.Recipient ?? "none"}. Set the IdP's recipient to the callback URL (Okta: Recipient URL, or " +
                "Use this for Recipient URL and Destination URL).");
        return OwnAddress(facts.Recipient ?? "no address");

        SamlLine OwnAddress(string received) => new(
            "recipient", SamlSides.Sp,
            $"The IdP addressed the answer to {received}, the app expects {expected}. The post reached the app, " +
            "so the address the IdP used works and the app's idea of its own address is wrong: BackendUrl or the " +
            "site in Sites, or the proxy's forwarded headers.");
    }

    private static bool SameUrl(string received, string expected) =>
        Uri.TryCreate(received, UriKind.Absolute, out var a)
        && Uri.TryCreate(expected, UriKind.Absolute, out var b)
        && string.Equals(a.AbsoluteUri, b.AbsoluteUri, StringComparison.Ordinal);

    private static SamlLine SignatureLine(SamlFacts facts)
    {
        if (facts.Signed == "neither")
            return new SamlLine(
                "unsigned", SamlSides.Idp,
                "Nothing is signed. Turn signing on at the IdP (Okta: Assertion Signature; Entra: Signing Option).");

        var trusted = string.Join(", ", facts.TrustedCertificates.Select(c => c.Thumbprint));
        if (facts.SigningCertificate is not { } signing)
            return new SamlLine(
                "certificate_unknown", SamlSides.Sp,
                "The signature doesn't verify with the certificates the app trusts " +
                $"({(trusted.Length == 0 ? "none" : trusted)}), and it names no certificate of its own. Compare them " +
                "with the IdP's signing certificate.");

        if (facts.TrustedCertificates.Any(c => string.Equals(c.Thumbprint, signing.Thumbprint, StringComparison.OrdinalIgnoreCase)))
            return new SamlLine(
                "signature_invalid", SamlSides.Idp,
                "Signed by a certificate the app trusts, but the signature doesn't verify: the response was changed " +
                "after signing, or signed with an algorithm the app refuses, such as SHA-1. Set the IdP to sign with SHA-256.");

        var newestTrusted = facts.TrustedCertificates.Select(c => Time(c.NotBefore)).Max();
        if (Time(signing.NotBefore) is { } signedFrom && (newestTrusted is null || signedFrom > newestTrusted))
            return new SamlLine(
                "certificate_rotated", SamlSides.Sp,
                $"The IdP signs with a newer certificate, {signing.Thumbprint}, than the one the app trusts " +
                $"({(trusted.Length == 0 ? "none" : trusted)}): it rotated it. Use MetadataUrl, or put the new " +
                "certificate in IdpCertificate.");

        return new SamlLine(
            "certificate_unknown", SamlSides.Sp,
            $"Signed by certificate {signing.Thumbprint}, which the app doesn't trust " +
            $"({(trusted.Length == 0 ? "none" : trusted)}): the configured certificate or metadata belongs to " +
            "another IdP app.");
    }

    private static string ClockText(SamlAnswer answer)
    {
        const string fix = " Check NTP on the app's servers first; if every attempt is off by about the same, it's a clock.";
        var at = Time(answer.At);
        if (at is not null && Time(answer.Facts.NotBefore) is { } notBefore && notBefore - at > SamlResponseReader.ClockTolerance)
            return $"The assertion was not valid for another {Seconds(notBefore - at.Value)} seconds when it arrived." + fix;
        if (at is not null && Time(answer.Facts.NotOnOrAfter) is { } notOnOrAfter)
            return $"The assertion had expired {Seconds(at.Value - notOnOrAfter)} seconds before it arrived." + fix;
        return "The assertion was outside its validity window." + fix;
    }

    private static SamlLine RequestNotFound(SamlAttempt attempt, SamlAnswer answer, Context context)
    {
        var lost = new SamlLine(
            "request_lost", SamlSides.Deployment,
            "The answer came within 10 minutes, but its request wasn't found: several app instances on the " +
            "InMemory store, or the IdP posting to another site than the one the sign-in started on.");

        if (Time(attempt.StartedAt) is { } started && Time(answer.At) is { } at)
            return at - started <= SamlOutcomes.AnswerWindow
                ? lost
                : new SamlLine(
                    "request_late", SamlSides.Neither,
                    "The person took longer than 10 minutes at the IdP, and the request had expired. Trying again works.");

        if (answer.Facts.RequestId is { } requestId && context.Answered.Contains(requestId))
            return new SamlLine(
                "answered_twice", SamlSides.Neither,
                "The same answer was posted twice, such as by the browser's back button. The first one counted.");

        return lost with
        {
            Text = "The answer names a request the record doesn't hold: several app instances on the InMemory " +
                   "store, or the IdP posting to another site than the one the sign-in started on.",
        };
    }

    private static string List(IReadOnlyList<string> values) => values.Count == 0 ? "none" : string.Join(", ", values);

    private static long Seconds(TimeSpan span) => (long)span.TotalSeconds;

    private static DateTimeOffset? Time(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return null;
        if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed))
            return parsed;
        try
        {
            return XmlConvert.ToDateTimeOffset(value);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>What a line needs to know of the provider's other attempts.</summary>
    private sealed class Context(IReadOnlyList<SamlAttempt> attempts, SamlProvider provider)
    {
        public SamlProvider Provider { get; } = provider;

        /// <summary>Whether any request in the ring came back.</summary>
        public bool AnyStartAnswered { get; } = attempts.Any(a => a.StartedAt is not null && a.Answer is not null);

        /// <summary>Whether anyone got through: signed in, or sent to registration.</summary>
        public bool AnySignedIn { get; } = attempts.Any(a =>
            a.Answer?.Outcome is SamlOutcomes.SignedIn or SamlOutcomes.Registration);

        /// <summary>The ids of the requests in the ring that have an answer.</summary>
        public IReadOnlySet<string> Answered { get; } =
            attempts.Where(a => a.StartedAt is not null && a.Answer is not null).Select(a => a.Id).ToHashSet(StringComparer.Ordinal);
    }
}

/// <summary>A line of the record: the rule that matched, the side to fix, and what to change.</summary>
/// <param name="Rule">The rule's name, such as <c>audience</c>.</param>
/// <param name="Side">One of <see cref="SamlSides"/>.</param>
/// <param name="Text">What to change, with the values the record kept.</param>
internal sealed record SamlLine(string Rule, string Side, string Text);

/// <summary>The side of a SAML setup a line points to.</summary>
internal static class SamlSides
{
    /// <summary>The app's settings.</summary>
    internal const string Sp = "sp";

    /// <summary>The IdP's settings.</summary>
    internal const string Idp = "idp";

    /// <summary>The two disagree, and either may change.</summary>
    internal const string Both = "both";

    /// <summary>How the app is run: its instances, its store, its clock, its proxy.</summary>
    internal const string Deployment = "deployment";

    /// <summary>Neither setup: the person, or chance.</summary>
    internal const string Neither = "neither";
}
