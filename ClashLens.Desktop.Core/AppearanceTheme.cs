namespace ClashLens.Desktop.Core;

public sealed record AppearanceTheme(string Id, string Name, bool Dark,
    string Window, string Panel, string Raised, string Border, string Text, string Muted,
    string Accent, string Selection, string AccentOn, string Hover, string Scroll,
    string Success, string Error, string WarningSoft, string ErrorSoft)
{
    private static readonly IReadOnlyList<AppearanceTheme> Themes = Array.AsReadOnly<AppearanceTheme>([
        new("mist-blue", "雾蓝", false, "#E9EFF9", "#FFFFFF", "#DFE7F7", "#C1CDE1", "#142842", "#435875", "#225DA7", "#D9E7FF", "#FFFFFF", "#EEF4FC", "#8098B8", "#146A4A", "#A83043", "#FFF0D3", "#FBE4E8"),
        new("pine", "松绿", false, "#E9F0EC", "#FCFDFB", "#DFEAE3", "#B8CEC1", "#1B2722", "#4A6057", "#22614E", "#D5EADD", "#FFFFFF", "#EDF5F0", "#78998A", "#126347", "#A22D43", "#FAEFD4", "#FBE4E9"),
        new("almond", "杏茶", false, "#F8EFE6", "#FFFCF7", "#EFE4D8", "#DBC8B8", "#2B201A", "#604B40", "#8D5135", "#F1DFCE", "#FFFFFF", "#FAF0E7", "#A58B7A", "#32613F", "#A52F43", "#F9EDD0", "#F9E2E6"),
        new("ink", "墨蓝", true, "#1B2C3D", "#172230", "#213246", "#425A73", "#EAF0F7", "#B6C6D7", "#91C7F1", "#28455F", "#132534", "#22394C", "#7895B2", "#A3DFC3", "#FF9FAF", "#443827", "#512C38"),
        new("lavender", "雾紫", false, "#F1EBF7", "#FCFBFE", "#E8E2F2", "#CDBFDE", "#251F30", "#594D68", "#65438F", "#EAE0F6", "#FFFFFF", "#F3EDF9", "#9383AE", "#24654D", "#A63345", "#F9ECD0", "#FBE3EA"),
        new("coral", "珊瑚灰", false, "#F1F3F4", "#FDFDFD", "#E8EBED", "#C9D0D4", "#222A32", "#4D5C66", "#AA4943", "#F9EBE9", "#FFFFFF", "#F5EFF0", "#85949F", "#176248", "#A62E3F", "#FBEFD4", "#F9E0E7"),
        new("graphite", "石墨金", true, "#222326", "#1D1E20", "#2D2E32", "#53545A", "#F1EEE8", "#C0BDB5", "#D4B479", "#40382E", "#302411", "#313135", "#88898E", "#B1D5AB", "#FFA4AA", "#463727", "#522E35")
    ]);

    public static IReadOnlyList<AppearanceTheme> All => Themes;
    public static AppearanceTheme Resolve(string? id) => Themes.FirstOrDefault(theme => theme.Id == id) ?? Themes[0];
}
