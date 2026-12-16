namespace NetworkAnalyzer.Core.Storage;

/// <summary>Chave tipada de configuração, com valor padrão usado quando não há valor salvo ou ele é inválido.</summary>
/// <param name="Name">Nome estável, em minúsculas e separado por pontos (p.ex. <c>ui.main-window.placement</c>).</param>
public sealed record SettingKey<T>(string Name, T DefaultValue)
{
    public string Name { get; } = Validate(Name);

    private static string Validate(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return name.Length <= 200 ? name : throw new ArgumentException("Nome de configuração muito longo.", nameof(name));
    }
}

/// <summary>Armazenamento persistente de configurações do usuário.</summary>
/// <remarks>
/// Leituras são síncronas e servidas de memória; escritas são persistidas de forma assíncrona.
/// Valores ilegíveis (p.ex. após mudança de formato) resultam no valor padrão, nunca em exceção.
/// </remarks>
public interface ISettingsStore
{
    T Get<T>(SettingKey<T> key);

    Task SetAsync<T>(SettingKey<T> key, T value, CancellationToken cancellationToken = default);

    Task RemoveAsync<T>(SettingKey<T> key, CancellationToken cancellationToken = default);
}
