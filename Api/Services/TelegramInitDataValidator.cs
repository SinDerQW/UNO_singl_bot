using System.Globalization;
using System.Security.Cryptography;
using System.Text;

public sealed class TelegramInitDataValidator
{
    private readonly byte[] _secretKey;
    private readonly int _maxAgeSeconds;

    public TelegramInitDataValidator(IConfiguration config)
    {
        var botToken = config["Telegram:BotToken"]
            ?? throw new InvalidOperationException("Telegram:BotToken is missing");
        _maxAgeSeconds = config.GetValue("Telegram:MaxInitDataAgeSeconds", 86400);

        // secret_key = HMAC_SHA256("WebAppData", botToken)
        _secretKey = HMACSHA256.HashData(
            Encoding.UTF8.GetBytes("WebAppData"),
            Encoding.UTF8.GetBytes(botToken));
    }

    public bool TryValidate(string? initData, out long telegramUserId)
    {
        telegramUserId = 0;
        if (string.IsNullOrWhiteSpace(initData))
            return false;

        var pairs = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in initData.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = part.IndexOf('=');
            if (idx <= 0) continue;

            var key = Uri.UnescapeDataString(part[..idx]);
            var value = Uri.UnescapeDataString(part[(idx + 1)..].Replace('+', ' '));
            pairs[key] = value;
        }

        if (!pairs.TryGetValue("hash", out var receivedHash))
            return false;

        if (pairs.TryGetValue("auth_date", out var authDateStr) &&
            long.TryParse(authDateStr, CultureInfo.InvariantCulture, out var authDate))
        {
            var age = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - authDate;
            if (age < 0 || age > _maxAgeSeconds)
                return false;
        }
        else
        {
            return false;
        }

        var dataCheckString = string.Join('\n', pairs
            .Where(kv => kv.Key != "hash")
            .OrderBy(kv => kv.Key, StringComparer.Ordinal)
            .Select(kv => $"{kv.Key}={kv.Value}"));

        var computedBytes = HMACSHA256.HashData(_secretKey, Encoding.UTF8.GetBytes(dataCheckString));
        var computedHex = Convert.ToHexString(computedBytes).ToLowerInvariant();

        var receivedBytes = Encoding.UTF8.GetBytes(receivedHash.ToLowerInvariant());
        var computedHexBytes = Encoding.UTF8.GetBytes(computedHex);

        if (receivedBytes.Length != computedHexBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(receivedBytes, computedHexBytes))
        {
            return false;
        }

        // При необходимости можно распарсить JSON из pairs["user"] для получения id
        if (pairs.TryGetValue("user", out var userJson))
        {
            using var doc = System.Text.Json.JsonDocument.Parse(userJson);
            if (doc.RootElement.TryGetProperty("id", out var idProp) && idProp.TryGetInt64(out var id))
            {
                telegramUserId = id;
            }
        }

        return true;
    }
}