using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Pins the admin sign-in throttle moved from airroamer (Server1#215, bam.useraccounts#86): failures lock sign-in,
/// attempts in flight count, and failures older than the window are forgotten.
/// </summary>
[UnitTestMenu("Admin login throttle Should", Selector = "alt")]
public class AdminLoginThrottleShould : UnitTestMenuContainer
{
    public AdminLoginThrottleShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void LockAfterRepeatedFailures()
    {
        When.A<ManualClock>("fails the limit, tries during the lockout, then after it", () => new ManualClock(), clock =>
        {
            AdminLoginThrottle throttle = new AdminLoginThrottle(clock);
            for (int attempt = 0; attempt < AdminLoginThrottle.MaxFailures; attempt++)
            {
                throttle.TryBeginAttempt(out _);
                throttle.EndAttempt(false);
            }
            bool locked = !throttle.TryBeginAttempt(out TimeSpan wait);
            clock.Advance(AdminLoginThrottle.Lockout - TimeSpan.FromSeconds(1));
            bool stillLocked = !throttle.TryBeginAttempt(out _);
            clock.Advance(TimeSpan.FromSeconds(1));
            bool open = throttle.TryBeginAttempt(out TimeSpan openWait);
            return new LockOutcome(locked, wait, stillLocked, open, openWait);
        })
        .TheTest
        .ShouldPass<LockOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the limit locks sign-in for the lockout ({outcome.Wait})", outcome.Locked && outcome.Wait == AdminLoginThrottle.Lockout);
            because.ItsTrue("a second before it ends it's still locked", outcome.StillLocked);
            because.ItsTrue("then it opens", outcome.Open && outcome.OpenWait == TimeSpan.Zero);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CountAttemptsStillInFlightAgainstTheLimit()
    {
        When.A<ManualClock>("begins the limit's worth of attempts without ending any, then ends one well", () => new ManualClock(), clock =>
        {
            AdminLoginThrottle throttle = new AdminLoginThrottle(clock);
            int begun = 0;
            for (int attempt = 0; attempt < AdminLoginThrottle.MaxFailures; attempt++)
            {
                begun += throttle.TryBeginAttempt(out _) ? 1 : 0;
            }
            bool over = throttle.TryBeginAttempt(out _);
            throttle.EndAttempt(true);
            bool afterSuccess = throttle.TryBeginAttempt(out _);
            return new InFlightOutcome(begun, over, afterSuccess);
        })
        .TheTest
        .ShouldPass<InFlightOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the limit's worth begin ({outcome.Begun})", outcome.Begun == AdminLoginThrottle.MaxFailures);
            because.ItsTrue("one more in flight is refused", !outcome.Over);
            because.ItsTrue("one ending frees a place", outcome.AfterSuccess);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ForgetFailuresOlderThanTheWindow()
    {
        When.A<ManualClock>("fails one short of the limit twice, a window apart", () => new ManualClock(), clock =>
        {
            AdminLoginThrottle throttle = new AdminLoginThrottle(clock);
            bool allBegan = true;
            for (int round = 0; round < 2; round++)
            {
                for (int attempt = 0; attempt < AdminLoginThrottle.MaxFailures - 1; attempt++)
                {
                    allBegan &= throttle.TryBeginAttempt(out _);
                    throttle.EndAttempt(false);
                }
                clock.Advance(round == 0 ? AdminLoginThrottle.Window : TimeSpan.Zero);
            }
            return new WindowOutcome(allBegan, throttle.TryBeginAttempt(out _));
        })
        .TheTest
        .ShouldPass<WindowOutcome>((because, outcome) =>
        {
            because.ItsTrue("every attempt began", outcome.AllBegan);
            because.ItsTrue("the first round was forgotten, so one more may try", outcome.OneMore);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private sealed record LockOutcome(bool Locked, TimeSpan Wait, bool StillLocked, bool Open, TimeSpan OpenWait);

    private sealed record InFlightOutcome(int Begun, bool Over, bool AfterSuccess);

    private sealed record WindowOutcome(bool AllBegan, bool OneMore);
}
