var builder = WebApplication.CreateBuilder(args);

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [];

builder.Services.AddCors(options =>
{
    options.AddPolicy("MiniAppCors", policy =>
    {
        policy.WithOrigins(allowedOrigins)
              .AllowAnyHeader()
              .AllowAnyMethod();
    });
});

builder.Services.AddSingleton<TelegramInitDataValidator>();

var app = builder.Build();

app.UseCors("MiniAppCors");

// Middleware для /api/* (кроме /health)
app.Use(async (context, next) =>
{
    if (!context.Request.Path.StartsWithSegments("/api") ||
        context.Request.Path.StartsWithSegments("/api/health"))
    {
        await next();
        return;
    }

    var initData = context.Request.Headers["X-Telegram-Init-Data"].FirstOrDefault();
    var validator = context.RequestServices.GetRequiredService<TelegramInitDataValidator>();

    if (!validator.TryValidate(initData, out var userId))
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsJsonAsync(new { error = "Invalid or expired Telegram initData" });
        return;
    }

    context.Items["TelegramUserId"] = userId;
    await next();
});

app.MapGet("/api/health", () => Results.Ok(new { ok = true }));

app.MapPost("/api/auth/verify", (HttpContext ctx) =>
{
    var userId = ctx.Items["TelegramUserId"];
    return Results.Ok(new { valid = true, telegramUserId = userId });
});

app.Run();