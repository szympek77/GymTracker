
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Globalization;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<AppDb>(o => o.UseSqlite("Data Source=gym.db"));
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o => { o.LoginPath = "/"; o.Cookie.Name = "gym.auth"; o.SlidingExpiration = true; });
builder.Services.AddAuthorization();

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDb>();
    db.Database.EnsureCreated();
}

app.UseDefaultFiles();
app.UseStaticFiles();

// -------- Auth --------
app.MapPost("/api/auth/register", async (AuthDto dto, AppDb db, HttpContext ctx) =>
{
    var email = (dto.Email ?? "").Trim().ToLowerInvariant();
    if (string.IsNullOrWhiteSpace(email) || string.IsNullOrEmpty(dto.Password)) return Results.BadRequest(new { error = "Podaj email i hasło" });
    if (await db.Users.AnyAsync(u => u.Email == email)) return Results.BadRequest(new { error = "Email już istnieje" });

    var salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
    var hash = Hash(dto.Password!, salt);
    var user = new User { Email = email, PasswordHash = hash, Salt = salt };
    db.Users.Add(user);
    await db.SaveChangesAsync();
    await SignIn(ctx, user);
    return Results.Ok(new { ok = true });
});

app.MapPost("/api/auth/login", async (AuthDto dto, AppDb db, HttpContext ctx) =>
{
    var email = (dto.Email ?? "").Trim().ToLowerInvariant();
    var user = await db.Users.SingleOrDefaultAsync(u => u.Email == email);
    if (user is null) return Results.BadRequest(new { error = "Nieprawidłowy email/hasło" });
    var hash = Hash(dto.Password ?? "", user.Salt);
    if (hash != user.PasswordHash) return Results.BadRequest(new { error = "Nieprawidłowy email/hasło" });
    await SignIn(ctx, user);
    return Results.Ok(new { ok = true });
});

app.MapPost("/api/auth/logout", async (HttpContext ctx) => { await ctx.SignOutAsync(); return Results.Ok(new { ok = true }); });
app.MapGet("/api/auth/me", (HttpContext ctx) => ctx.User.Identity?.IsAuthenticated == true ? Results.Ok(new { email = ctx.User.Identity!.Name }) : Results.Unauthorized());

// -------- Sessions (per user) --------
app.MapGet("/api/sessions", async (HttpContext ctx, AppDb db) =>
{
    var uid = RequireUserId(ctx);
    var list = await db.Sessions.Where(s => s.UserId == uid)
        .OrderBy(s => s.Date)
        .Include(s => s.Exercises)!.ThenInclude(e => e!.Sets)
        .ToListAsync();

    var dto = list.Select(s => new SessionDto
    {
        Id = s.Id,
        Date = s.Date.ToString("yyyy-MM-dd"),
        Split = s.Split,
        Exercises = s.Exercises!.Select(e => new ExerciseDto
        {
            Name = e.Name,
            Sets = e.Sets!.Select(x => new SetDto { Reps = x.Reps, Weight = x.Weight }).ToList()
        }).ToList()
    }).ToList();

    return Results.Ok(dto);
}).RequireAuthorization();

app.MapPost("/api/sessions", async (HttpContext ctx, AppDb db, SessionDto dto) =>
{
    var uid = RequireUserId(ctx);
    var entity = new Session
    {
        UserId = uid,
        Date = ParseDateOrToday(dto.Date),
        Split = dto.Split ?? "",
        Exercises = (dto.Exercises ?? new List<ExerciseDto>()).Select(e => new Exercise
        {
            Name = e.Name ?? "",
            Sets = (e.Sets ?? new List<SetDto>()).Select(s => new Set { Reps = s.Reps, Weight = s.Weight }).ToList()
        }).ToList()
    };
    db.Sessions.Add(entity);
    await db.SaveChangesAsync();
    return Results.Ok(new { id = entity.Id });
}).RequireAuthorization();

app.MapPut("/api/sessions/{id:int}", async (int id, HttpContext ctx, AppDb db, SessionDto dto) =>
{
    var uid = RequireUserId(ctx);
    var s = await db.Sessions.Include(x => x.Exercises)!.ThenInclude(x => x!.Sets).SingleOrDefaultAsync(x => x.Id == id && x.UserId == uid);
    if (s is null) return Results.NotFound();
    s.Date = ParseDateOrToday(dto.Date);
    s.Split = dto.Split ?? "";
    db.Sets.RemoveRange(s.Exercises!.SelectMany(e => e.Sets!));
    db.Exercises.RemoveRange(s.Exercises!);
    s.Exercises = (dto.Exercises ?? new List<ExerciseDto>()).Select(e => new Exercise
    {
        Name = e.Name ?? "",
        Sets = (e.Sets ?? new List<SetDto>()).Select(ss => new Set { Reps = ss.Reps, Weight = ss.Weight }).ToList()
    }).ToList();
    await db.SaveChangesAsync();
    return Results.Ok(new { ok = true });
}).RequireAuthorization();

app.MapDelete("/api/sessions/{id:int}", async (int id, HttpContext ctx, AppDb db) =>
{
    var uid = RequireUserId(ctx);
    var s = await db.Sessions.SingleOrDefaultAsync(x => x.Id == id && x.UserId == uid);
    if (s is null) return Results.NotFound();
    db.Sessions.Remove(s);
    await db.SaveChangesAsync();
    return Results.Ok(new { ok = true });
}).RequireAuthorization();

// -------- Import / Export (per user) --------
app.MapGet("/api/sessions/export", async (HttpContext ctx, AppDb db) =>
{
    var uid = RequireUserId(ctx);
    var data = await db.Sessions.Where(s => s.UserId == uid).Include(s => s.Exercises)!.ThenInclude(e => e!.Sets).ToListAsync();
    var dto = data.Select(s => new SessionDto
    {
        Id = s.Id,
        Date = s.Date.ToString("yyyy-MM-dd"),
        Split = s.Split,
        Exercises = s.Exercises!.Select(e => new ExerciseDto
        {
            Name = e.Name,
            Sets = e.Sets!.Select(x => new SetDto { Reps = x.Reps, Weight = x.Weight }).ToList()
        }).ToList()
    }).ToList();
    return Results.Json(dto);
}).RequireAuthorization();

app.MapPost("/api/sessions/import", async (HttpContext ctx, AppDb db, List<SessionDto> list) =>
{
    var uid = RequireUserId(ctx);
    db.Sessions.RemoveRange(db.Sessions.Where(s => s.UserId == uid));
    await db.SaveChangesAsync();

    foreach (var dto in list)
    {
        var s = new Session
        {
            UserId = uid,
            Date = ParseDateOrToday(dto.Date),
            Split = dto.Split ?? "",
            Exercises = (dto.Exercises ?? new List<ExerciseDto>()).Select(e => new Exercise
            {
                Name = e.Name ?? "",
                Sets = (e.Sets ?? new List<SetDto>()).Select(ss => new Set { Reps = ss.Reps, Weight = ss.Weight }).ToList()
            }).ToList()
        };
        db.Sessions.Add(s);
    }
    await db.SaveChangesAsync();
    return Results.Ok(new { ok = true });
}).RequireAuthorization();

app.Run();

// -------- Helpers --------
static string Hash(string password, string salt)
{
    using var sha = SHA256.Create();
    var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(password + salt));
    return Convert.ToBase64String(bytes);
}
static async Task SignIn(HttpContext ctx, User user)
{
    var claims = new List<Claim> { new(ClaimTypes.Name, user.Email), new(ClaimTypes.NameIdentifier, user.Id.ToString()) };
    var id = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(id));
}
static int RequireUserId(HttpContext ctx)
{
    var id = ctx.User.FindFirstValue(ClaimTypes.NameIdentifier);
    if (id is null) throw new Exception("401");
    return int.Parse(id);
}
static DateOnly ParseDateOrToday(string? s)
{
    if (!string.IsNullOrWhiteSpace(s))
    {
        if (DateOnly.TryParse(s, out var d)) return d;
        if (DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out d)) return d;
        if (DateTime.TryParse(s, out var dt)) return DateOnly.FromDateTime(dt);
    }
    return DateOnly.FromDateTime(DateTime.Today);
}

// -------- Models / Db --------
class AuthDto { public string? Email { get; set; } public string? Password { get; set; } }

class SessionDto
{
    public int Id { get; set; }
    public string? Date { get; set; }
    public string? Split { get; set; }
    public List<ExerciseDto>? Exercises { get; set; }
}
class ExerciseDto
{
    public string? Name { get; set; }
    public List<SetDto>? Sets { get; set; }
}
class SetDto { public int Reps { get; set; } public double Weight { get; set; } }

class AppDb : DbContext
{
    public AppDb(DbContextOptions<AppDb> o) : base(o) { }
    public DbSet<User> Users => Set<User>();
    public DbSet<Session> Sessions => Set<Session>();
    public DbSet<Exercise> Exercises => Set<Exercise>();
    public DbSet<Set> Sets => Set<Set>();
    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<User>().HasIndex(u => u.Email).IsUnique();
        b.Entity<Session>().HasMany(s => s.Exercises).WithOne().OnDelete(DeleteBehavior.Cascade);
        b.Entity<Exercise>().HasMany(e => e.Sets).WithOne().OnDelete(DeleteBehavior.Cascade);
    }
}

class User
{
    public int Id { get; set; }
    public string Email { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public string Salt { get; set; } = "";
}

class Session
{
    public int Id { get; set; }
    public int UserId { get; set; }
    public DateOnly Date { get; set; }
    public string Split { get; set; } = "";
    public List<Exercise>? Exercises { get; set; }
}
class Exercise
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public List<Set>? Sets { get; set; }
}
class Set
{
    public int Id { get; set; }
    public int Reps { get; set; }
    public double Weight { get; set; }
}
