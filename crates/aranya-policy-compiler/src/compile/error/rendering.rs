use std::{borrow::Cow, iter::once};

use annotate_snippets::{AnnotationKind, Group, Level, Renderer, Snippet};
use aranya_policy_ast::{Span, Spanned as _};
use indexmap::IndexSet;
use itertools::Itertools as _;

use crate::compile::error;

/// Trait for compiler errors that can render themselves as annotated source snippets.
///
/// Each error type implements this to produce rich diagnostic output via `annotate-snippets`.
pub(crate) trait Error: Send + Sync + 'static {
    /// Short single-line description of the error.
    fn description(&self) -> Cow<'_, str>;

    /// Append annotated snippet groups for this error to `report`.
    ///
    /// `input` is the full policy source text.
    fn add_group<'a>(&'a self, input: &'a str, report: &mut Vec<Group<'a>>);

    /// Render the full diagnostic using `annotate-snippets`.
    ///
    /// Default implementation calls `add_group` and renders with `Renderer::plain()`.
    fn render(&self, input: &str) -> String {
        let mut report = Vec::new();
        self.add_group(input, &mut report);
        Renderer::plain().render(&report)
    }
}

impl<E: SimpleError> Error for E {
    fn description(&self) -> Cow<'_, str> {
        <E as SimpleError>::description(self)
    }

    fn add_group<'a>(&'a self, input: &'a str, report: &mut Vec<Group<'a>>) {
        let title = Level::ERROR.primary_title(self.title());
        let mut first = true;
        let annotations = self.annotations().into_iter().map(|(span, text)| {
            let kind = if first {
                first = false;
                AnnotationKind::Primary
            } else if text.is_empty() {
                AnnotationKind::Visible
            } else {
                AnnotationKind::Context
            };
            let mut annotation = kind.span(span.into());
            if !text.is_empty() {
                annotation = annotation.label(text).highlight_source(true);
            }
            annotation
        });
        let group = title.element(Snippet::source(input).annotations(annotations));
        let group = self.notes().into_iter().fold(group, |group, note| {
            group.element(Level::NOTE.message(note))
        });
        report.push(group);
    }
}

trait SimpleError: Send + Sync + 'static {
    fn description(&self) -> Cow<'_, str>;
    fn title(&self) -> Cow<'_, str> {
        self.description()
    }
    /// Messages pointing to locations of errors or previous definitions.
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)>;
    /// Spanless notes rendered after the annotated snippet.
    fn notes(&self) -> impl IntoIterator<Item = Cow<'_, str>> {
        core::iter::empty()
    }
}

fn just(span: Span) -> core::iter::Once<(Span, Cow<'static, str>)> {
    once((span, "".into()))
}

impl SimpleError for error::InvalidStatement {
    fn description(&self) -> Cow<'_, str> {
        format!("statement not allowed in {} context", self.0).into()
    }
    fn title(&self) -> Cow<'_, str> {
        "invalid statement".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        [
            (self.1, SimpleError::description(self)),
            (self.0.span(), "".into()),
        ]
    }
}

impl SimpleError for error::InvalidExpression {
    fn description(&self) -> Cow<'_, str> {
        format!("invalid expression: {:?}", self.1).into()
    }
    fn title(&self) -> Cow<'_, str> {
        "invalid expression".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((self.1.span, self.0.into())).chain(self.2.map(|span| (span, "".into())))
    }
}

impl SimpleError for error::InvalidType {
    fn description(&self) -> Cow<'_, str> {
        format!("invalid type: {}", self.found_type).into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((
            self.found_expr,
            format!(
                "expected `{}` but found `{}`",
                self.expected, self.found_type
            )
            .into(),
        ))
        .chain(
            self.expected_span
                .map(|span| (span, "expected because of this".into())),
        )
    }
}

impl SimpleError for error::InvalidCallColor {
    fn description(&self) -> Cow<'_, str> {
        self.0.to_string().into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((self.1, "function call not valid in this context".into()))
            .chain(self.2.map(|x| (x, "".into())))
    }
}

impl SimpleError for error::InvalidPolicySignature {
    fn description(&self) -> Cow<'_, str> {
        "invalid signature for `policy` block".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((
            self.0,
            "`policy` blocks do not take additional arguments".into(),
        ))
    }
}

impl Error for error::InvalidGetKeySignature {
    fn description(&self) -> Cow<'_, str> {
        "invalid signature for `get_key` block".into()
    }
    fn add_group<'a>(&'a self, input: &'a str, report: &mut Vec<Group<'a>>) {
        let mut group = Group::with_title(Level::ERROR.primary_title(self.description()));
        if let Some(envelope) = self.envelope {
            group = group.element(
                Snippet::source(input).annotation(
                    AnnotationKind::Primary
                        .span(envelope.into())
                        .label("`get_key` does not take `envelope`"),
                ),
            );
        }
        if let Some(rest) = self.other_params {
            group = group.element(
                Snippet::source(input).annotation(
                    AnnotationKind::Primary
                        .span(rest.into())
                        .label("expected one named param of type `id`"),
                ),
            );
        }
        report.push(group);
        if let Some(return_type) = &self.return_type {
            return_type.add_group(input, report);
        }
    }
}

impl SimpleError for error::BadArgument {
    fn description(&self) -> Cow<'_, str> {
        "bad argument".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((self.1, self.0.as_str().into()))
    }
}

impl SimpleError for error::UnusedValue {
    fn description(&self) -> Cow<'_, str> {
        "unused value".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((self.0, "expression values must be used".into()))
    }
}

impl SimpleError for error::NotDefined {
    fn description(&self) -> Cow<'_, str> {
        format!("{} is not defined", self.0).into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((self.0.span(), "used here".into()))
    }
}

impl Error for error::InvalidStructLiteral {
    fn description(&self) -> Cow<'_, str> {
        "invalid struct literal".into()
    }
    fn add_group<'a>(&'a self, input: &'a str, report: &mut Vec<Group<'a>>) {
        if let Some(e) = &self.missing {
            e.add_group(input, report);
        }
        for e in &self.unknown {
            e.add_group(input, report);
        }
        for e in &self.duplicate {
            e.add_group(input, report);
        }
        for e in &self.mismatch {
            e.add_group(input, report);
        }
    }
}

impl error::MissingFields {
    fn fields(&self) -> impl core::fmt::Display {
        core::fmt::from_fn(|f| match self.fields.as_slice() {
            [] => unreachable!(),
            [x] => write!(f, "`{x}`"),
            [x, y] => write!(f, "`{x}` and `{y}`"),
            [many @ .., last] => {
                for x in many {
                    write!(f, "`{x}`, ")?;
                }
                write!(f, "and `{last}`")
            }
        })
    }
}

impl SimpleError for error::MissingFields {
    fn description(&self) -> Cow<'_, str> {
        let pluralized = if self.fields.len() == 1 {
            "field"
        } else {
            "fields"
        };
        let fields = self.fields();
        let name = self.literal.as_str();
        format!("missing {pluralized} {fields} in struct literal for `{name}`").into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((
            self.literal.span,
            format!("missing {}", self.fields()).into(),
        ))
    }
}

impl SimpleError for error::UnknownField {
    fn description(&self) -> Cow<'_, str> {
        format!(
            "struct `{}` has no field named `{}`",
            self.literal, self.field
        )
        .into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((self.field.span, "unknown field".into()))
    }
}

impl SimpleError for error::DuplicateField {
    fn description(&self) -> Cow<'_, str> {
        format!("field `{}` specified more than once", self.first).into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((
            self.first.span,
            format!("first use of `{}`", self.first).into(),
        ))
        .chain(self.rest.iter().map(|x| (x.span, "used again".into())))
    }
}

impl SimpleError for error::AlreadyDefined {
    fn description(&self) -> Cow<'_, str> {
        format!(
            "the name `{}` is defined multiple times",
            self.primary.name()
        )
        .into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        let Self { primary, prev } = self;
        // Flavors, builtins, and FFI definitions have no source location.
        if let error::Reference::Flavor(_) = prev {
            return vec![(primary.span(), format!("reserved for {prev}").into())];
        }
        let mut annotations = vec![(
            primary.span(),
            format!("re-defined as {primary} here").into(),
        )];
        if !prev.span().is_empty() {
            annotations.push((prev.span(), format!("defined as {prev} previously").into()));
        }
        annotations
    }
    fn notes(&self) -> impl IntoIterator<Item = Cow<'_, str>> {
        let Self { prev, .. } = self;
        // Builtins and FFI definitions have no source location, so describe
        // the previous definition in a note instead of a label.
        if !prev.span().is_empty() || matches!(prev, error::Reference::Flavor(_)) {
            return None;
        }
        Some(match prev {
            error::Reference::Callable(_) => "already defined by a builtin".into(),
            _ => format!("already defined as {prev}").into(),
        })
    }
}

impl SimpleError for error::DuplicateMatchPatterns {
    fn description(&self) -> Cow<'_, str> {
        "duplicate match patterns found".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        [
            (self.patt2, "duplicate pattern".into()),
            (self.patt1, "first defined here".into()),
        ]
    }
}

impl SimpleError for error::InvalidFactLiteral {
    fn description(&self) -> Cow<'_, str> {
        format!("fact literal does not match definition: {}", self.note).into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((self.span, self.note.as_str().into()))
            .chain(self.context.as_ref().map(|(txt, span)| (*span, txt.into())))
    }
}

impl SimpleError for error::NoReturn {
    fn description(&self) -> Cow<'_, str> {
        "missing return statement".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((self.0, "no return found in this body".into()))
    }
}

impl SimpleError for error::NoPublishOrActionCall {
    fn description(&self) -> Cow<'_, str> {
        "action must publish or call another action".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        once((
            self.0,
            "no publish or action call found in this action".into(),
        ))
    }
}

impl SimpleError for error::DuplicateSourceFields {
    fn description(&self) -> Cow<'_, str> {
        format!(
            "struct `{}` and struct `{}` have at least 1 field with the same name",
            self.struct_1.0, self.struct_2.0
        )
        .into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        let (ref type1, span1) = self.struct_1;
        let (ref type2, span2) = self.struct_2;
        [
            (span1, format!("type `{type1}`").into()),
            (span2, format!("type `{type2}`").into()),
            (self.literal_expr, "".into()),
        ]
    }
}

impl SimpleError for error::SourceStructNotSubsetOfBase {
    fn description(&self) -> Cow<'_, str> {
        format!(
            "struct `{}` must be a subset of struct `{}`",
            self.source.0, self.base
        )
        .into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        [
            (self.source.1, format!("type `{}`", self.source.0).into()),
            (self.literal_expr, "".into()),
        ]
    }
}

impl SimpleError for error::NoOpStructComp {
    fn description(&self) -> Cow<'_, str> {
        "A struct literal has all its fields explicitly specified while also having 1 or more struct compositions".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        just(self.0)
    }
}

impl SimpleError for error::InvalidSubstruct {
    fn description(&self) -> Cow<'_, str> {
        format!(
            "invalid substruct operation: struct `{}` must be a subset of struct `{}`",
            self.sub, self.lhs.0
        )
        .into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        [
            (
                self.sub.span,
                format!("`{}` is not a subset of `{}`", self.sub, self.lhs.0).into(),
            ),
            (self.lhs.1, format!("type `{}`", self.lhs.0).into()),
        ]
    }
}

impl SimpleError for error::MissingDefaultPattern {
    fn description(&self) -> Cow<'_, str> {
        "Missing default pattern in `match` statement/expression".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        just(self.0)
    }
}

impl SimpleError for error::UnreachableMatchArm {
    fn description(&self) -> Cow<'_, str> {
        "unreachable match arm".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        just(self.0)
    }
}

impl SimpleError for error::RedundantMatchArm {
    fn description(&self) -> Cow<'_, str> {
        "redundant literal pattern in same arm — binding already matches all values".into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        just(self.0)
    }
}

impl SimpleError for error::InvalidReturn {
    fn description(&self) -> Cow<'_, str> {
        self.message.as_str().into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        just(self.span)
    }
}

impl SimpleError for error::DebugModeRequired {
    fn description(&self) -> Cow<'_, str> {
        format!("`{}` found with debug mode disabled", self.name).into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        just(self.span)
    }
}

impl SimpleError for error::InvalidCast {
    fn description(&self) -> Cow<'_, str> {
        format!(
            "invalid cast: `{}` cannot be converted to `{}`",
            self.lhs.0, self.rhs
        )
        .into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        [
            (
                self.rhs.span,
                format!("`{}` cannot be converted to `{}`", self.lhs.0, self.rhs).into(),
            ),
            (self.lhs.1, format!("type `{}`", self.lhs.0).into()),
        ]
    }
}

impl Error for error::CyclicTypeDefinitions {
    fn description(&self) -> Cow<'_, str> {
        self.0.as_str().into()
    }
    fn add_group<'a>(&'a self, input: &'a str, report: &mut Vec<Group<'a>>) {
        for cycle in &self.1 {
            let label = format!("cycle found: [{}]", cycle.iter().format(", "));
            let title = Level::ERROR.primary_title(label);

            let annotations: Vec<_> = cycle
                .iter()
                .map(|id| AnnotationKind::Context.span(id.span.into()))
                .collect();

            report.push(title.element(Snippet::source(input).annotations(annotations)));
        }
    }
}

impl Error for error::RecursiveCall {
    fn description(&self) -> Cow<'_, str> {
        // List callers, in order
        let callers: IndexSet<_> = self.calls.iter().map(|(caller, _)| caller).collect();
        let summary = std::fmt::from_fn(|f| {
            for (i, caller) in callers.iter().enumerate() {
                let sep = if i > 0 { ", " } else { "" };
                write!(f, "{sep}`{caller}`")?;
            }
            f.write_str(if callers.len() > 1 {
                " call each other"
            } else {
                " calls itself"
            })
        });
        format!("recursive call: {summary}").into()
    }
    fn add_group<'a>(&'a self, input: &'a str, report: &mut Vec<Group<'a>>) {
        let title = Level::ERROR.primary_title(self.description());
        let annotations = self.calls.iter().map(|(caller, callee)| {
            AnnotationKind::Primary
                .span(callee.span.into())
                .label(format!("`{caller}` calls `{}`", callee.inner))
        });
        report.push(title.element(Snippet::source(input).annotations(annotations)));
    }
}

impl SimpleError for error::StructCompositionTypeMismatch {
    fn description(&self) -> Cow<'_, str> {
        format!(
            "struct composition type mismatch: field `{}` expects `{}` but found `{}`",
            self.field_name, self.expected_type, self.found_type
        )
        .into()
    }
    fn annotations(&self) -> impl IntoIterator<Item = (Span, Cow<'_, str>)> {
        [
            (
                self.found_span,
                format!("but field `{}` is `{}`", self.field_name, self.found_type).into(),
            ),
            (
                self.expected_span,
                format!(
                    "field `{}` expects `{}`",
                    self.field_name, self.expected_type
                )
                .into(),
            ),
            (self.literal_span, "".into()),
            (self.composition_span, "composed here".into()),
        ]
    }
}

impl Error for error::BugError {
    fn description(&self) -> Cow<'_, str> {
        self.0.to_string().into()
    }
    fn add_group<'a>(&self, _input: &'a str, report: &mut Vec<Group<'a>>) {
        // Bug errors are internal — minimal rendering
        let title = Level::ERROR.primary_title(self.0.to_string());
        report.push(Group::with_title(title));
    }
}

impl Error for error::UnknownError {
    fn description(&self) -> Cow<'_, str> {
        format!("unknown error: {}", self.0).into()
    }
    fn add_group<'a>(&'a self, input: &'a str, report: &mut Vec<Group<'a>>) {
        let title = Level::ERROR.primary_title("unknown error");
        match self.1 {
            None => report.push(Group::with_title(title)),
            Some(span) => {
                report.push(
                    title.element(
                        Snippet::source(input).annotation(
                            AnnotationKind::Primary
                                .span(span.into())
                                .label(self.0.clone()),
                        ),
                    ),
                );
            }
        }
    }
}

impl Error for error::UnusedVariable {
    fn description(&self) -> Cow<'_, str> {
        format!(
            "unused variable(s): {}",
            self.names
                .iter()
                .format_with(", ", |name, f| f(&format_args!("`{name}`")))
        )
        .into()
    }
    fn add_group<'a>(&'a self, input: &'a str, report: &mut Vec<Group<'a>>) {
        let title = Level::ERROR.primary_title(self.description());
        report.push(
            title.element(
                Snippet::source(input).annotations(self.names.iter().map(|name| {
                    AnnotationKind::Primary
                        .span(name.span.into())
                        .label("never used")
                })),
            ),
        );
    }
}
