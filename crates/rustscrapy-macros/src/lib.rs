#![forbid(unsafe_code)]
//! Procedural macro implementing `#[derive(FromResponse)]` for RustScrapy.
//!
//! Inspired by GoScrapy's `gosm` struct-tag mapper, with compile-time type safety
//! and zero reflection overhead:
//!
//! ```ignore
//! #[derive(Debug, serde::Serialize, rustscrapy_macros::FromResponse)]
//! #[scrape(container_css = "article.product_pod")]
//! struct Book {
//!     #[scrape(css = "h3 a", attr = "title")]
//!     title: String,
//!     #[scrape(css = ".price_color::text", regex = r"([0-9.]+)")]
//!     price: f64,
//!     #[scrape(css = "h3 a::attr(href)", urljoin)]
//!     url: String,
//!     #[scrape(css = ".tag::text")]
//!     tags: Vec<String>,
//!     #[scrape(css = ".subtitle::text")]
//!     subtitle: Option<String>,
//! }
//! ```

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{
    Attribute, Data, DeriveInput, Fields, GenericArgument, LitBool, LitStr, PathArguments, Type, parse_macro_input,
};

/// Derives `rustscrapy_core::FromResponse` and `rustscrapy_core::FromElement`.
#[proc_macro_derive(FromResponse, attributes(scrape))]
pub fn derive_from_response(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_derive(&input) {
        Ok(ts) => ts.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

#[derive(Default)]
struct ContainerOpts {
    container_css: Option<String>,
    container_xpath: Option<String>,
    container_json: Option<String>,
}

struct FieldOpts {
    css: Option<String>,
    xpath: Option<String>,
    json: Option<String>,
    regex: Option<String>,
    attr: Option<String>,
    html: bool,
    trim: bool,
    lowercase: bool,
    uppercase: bool,
    urljoin: bool,
    nested: bool,
    default: Option<String>,
}

impl Default for FieldOpts {
    fn default() -> Self {
        Self {
            css: None,
            xpath: None,
            json: None,
            regex: None,
            attr: None,
            html: false,
            trim: true,
            lowercase: false,
            uppercase: false,
            urljoin: false,
            nested: false,
            default: None,
        }
    }
}

fn parse_container_attrs(attrs: &[Attribute]) -> syn::Result<ContainerOpts> {
    let mut opts = ContainerOpts::default();
    for attr in attrs {
        if !attr.path().is_ident("scrape") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("container_css") {
                let s: LitStr = meta.value()?.parse()?;
                opts.container_css = Some(s.value());
                Ok(())
            } else if meta.path.is_ident("container_xpath") {
                let s: LitStr = meta.value()?.parse()?;
                opts.container_xpath = Some(s.value());
                Ok(())
            } else if meta.path.is_ident("container_json") {
                let s: LitStr = meta.value()?.parse()?;
                opts.container_json = Some(s.value());
                Ok(())
            } else {
                Err(meta.error("unknown container #[scrape(...)] attribute (expected container_css, container_xpath, or container_json)"))
            }
        })?;
    }
    Ok(opts)
}

fn parse_field_attrs(attrs: &[Attribute]) -> syn::Result<FieldOpts> {
    let mut opts = FieldOpts::default();
    for attr in attrs {
        if !attr.path().is_ident("scrape") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("css") {
                opts.css = Some(meta.value()?.parse::<LitStr>()?.value());
                Ok(())
            } else if meta.path.is_ident("xpath") {
                opts.xpath = Some(meta.value()?.parse::<LitStr>()?.value());
                Ok(())
            } else if meta.path.is_ident("json") {
                opts.json = Some(meta.value()?.parse::<LitStr>()?.value());
                Ok(())
            } else if meta.path.is_ident("regex") {
                opts.regex = Some(meta.value()?.parse::<LitStr>()?.value());
                Ok(())
            } else if meta.path.is_ident("attr") {
                opts.attr = Some(meta.value()?.parse::<LitStr>()?.value());
                Ok(())
            } else if meta.path.is_ident("default") {
                opts.default = Some(meta.value()?.parse::<LitStr>()?.value());
                Ok(())
            } else if meta.path.is_ident("html") {
                opts.html = true;
                Ok(())
            } else if meta.path.is_ident("trim") {
                if meta.input.peek(syn::Token![=]) {
                    opts.trim = meta.value()?.parse::<LitBool>()?.value();
                } else {
                    opts.trim = true;
                }
                Ok(())
            } else if meta.path.is_ident("lowercase") {
                opts.lowercase = true;
                Ok(())
            } else if meta.path.is_ident("uppercase") {
                opts.uppercase = true;
                Ok(())
            } else if meta.path.is_ident("urljoin") {
                opts.urljoin = true;
                Ok(())
            } else if meta.path.is_ident("nested") {
                opts.nested = true;
                Ok(())
            } else {
                Err(meta.error("unknown field #[scrape(...)] attribute"))
            }
        })?;
    }
    Ok(opts)
}

fn unwrap_generic<'a>(ty: &'a Type, wrapper: &str) -> Option<&'a Type> {
    let Type::Path(tp) = ty else {
        return None;
    };
    let seg = tp.path.segments.last()?;
    if seg.ident != wrapper {
        return None;
    }
    let PathArguments::AngleBracketed(args) = &seg.arguments else {
        return None;
    };
    match args.args.first()? {
        GenericArgument::Type(inner) => Some(inner),
        _ => None,
    }
}

fn opt_str_tokens(opt: &Option<String>) -> TokenStream2 {
    match opt {
        Some(s) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    }
}

fn expand_derive(input: &DeriveInput) -> syn::Result<TokenStream2> {
    let struct_name = &input.ident;
    let container_opts = parse_container_attrs(&input.attrs)?;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let fields = match &input.data {
        Data::Struct(s) => match &s.fields {
            Fields::Named(named) => &named.named,
            _ => {
                return Err(syn::Error::new_spanned(
                    input,
                    "#[derive(FromResponse)] supports only structs with named fields",
                ));
            }
        },
        _ => {
            return Err(syn::Error::new_spanned(
                input,
                "#[derive(FromResponse)] supports only structs",
            ));
        }
    };

    let mut field_inits = Vec::new();
    for field in fields {
        let ident = field.ident.as_ref().expect("named field");
        let field_name_str = ident.to_string();
        let ty = &field.ty;
        let opts = parse_field_attrs(&field.attrs)?;

        let css_tok = opt_str_tokens(&opts.css);
        let xpath_tok = opt_str_tokens(&opts.xpath);
        let json_tok = opt_str_tokens(&opts.json);
        let regex_tok = opt_str_tokens(&opts.regex);
        let attr_tok = opt_str_tokens(&opts.attr);
        let default_tok = opt_str_tokens(&opts.default);
        let html_val = opts.html;
        let trim_val = opts.trim;
        let lower_val = opts.lowercase;
        let upper_val = opts.uppercase;
        let base_expr = if opts.urljoin {
            quote!(base_url)
        } else {
            quote!(::core::option::Option::None)
        };

        let init = if opts.nested {
            if let Some(inner_ty) = unwrap_generic(ty, "Vec") {
                let list_expr = nested_list_expr(&opts)?;
                quote! {
                    #ident: {
                        let __list = #list_expr;
                        let mut __items = ::std::vec::Vec::new();
                        for __sub in __list.into_selectors() {
                            __items.push(<#inner_ty as ::rustscrapy_core::FromElement>::from_selector(&__sub, base_url)?);
                        }
                        __items
                    }
                }
            } else if let Some(inner_ty) = unwrap_generic(ty, "Option") {
                let list_expr = nested_list_expr(&opts)?;
                quote! {
                    #ident: {
                        let __list = #list_expr;
                        match __list.into_selectors().into_iter().next() {
                            ::core::option::Option::Some(__sub) => {
                                ::core::option::Option::Some(<#inner_ty as ::rustscrapy_core::FromElement>::from_selector(&__sub, base_url)?)
                            }
                            ::core::option::Option::None => ::core::option::Option::None,
                        }
                    }
                }
            } else {
                let list_expr = nested_list_expr(&opts)?;
                quote! {
                    #ident: {
                        let __list = #list_expr;
                        let __sub = __list.into_selectors().into_iter().next().ok_or_else(|| {
                            ::rustscrapy_core::RustScrapyError::Extraction {
                                field: #field_name_str.to_string(),
                                reason: "nested selector matched no element".to_string(),
                            }
                        })?;
                        <#ty as ::rustscrapy_core::FromElement>::from_selector(&__sub, base_url)?
                    }
                }
            }
        } else if let Some(inner_ty) = unwrap_generic(ty, "Vec") {
            quote! {
                #ident: {
                    let __vals = ::rustscrapy_core::extract_helpers::query_values(
                        sel,
                        #css_tok,
                        #xpath_tok,
                        #json_tok,
                        #regex_tok,
                        #attr_tok,
                        #html_val,
                        #trim_val,
                        #lower_val,
                        #upper_val,
                        #base_expr,
                    )?;
                    ::rustscrapy_core::extract_helpers::parse_vec::<#inner_ty>(#field_name_str, __vals)?
                }
            }
        } else if let Some(inner_ty) = unwrap_generic(ty, "Option") {
            quote! {
                #ident: {
                    let __vals = ::rustscrapy_core::extract_helpers::query_values(
                        sel,
                        #css_tok,
                        #xpath_tok,
                        #json_tok,
                        #regex_tok,
                        #attr_tok,
                        #html_val,
                        #trim_val,
                        #lower_val,
                        #upper_val,
                        #base_expr,
                    )?;
                    ::rustscrapy_core::extract_helpers::parse_opt::<#inner_ty>(__vals.into_iter().next(), #default_tok)
                }
            }
        } else {
            quote! {
                #ident: {
                    let __vals = ::rustscrapy_core::extract_helpers::query_values(
                        sel,
                        #css_tok,
                        #xpath_tok,
                        #json_tok,
                        #regex_tok,
                        #attr_tok,
                        #html_val,
                        #trim_val,
                        #lower_val,
                        #upper_val,
                        #base_expr,
                    )?;
                    ::rustscrapy_core::extract_helpers::parse_one::<#ty>(
                        #field_name_str,
                        __vals.into_iter().next(),
                        #default_tok,
                    )?
                }
            }
        };
        field_inits.push(init);
    }

    let extract_all_impl = if let Some(css) = &container_opts.container_css {
        quote! {
            impl #impl_generics #struct_name #ty_generics #where_clause {
                /// Extracts every matching container element from `resp` into a `Vec<Self>`.
                pub fn extract_all(resp: &::rustscrapy_core::Response) -> ::rustscrapy_core::Result<::std::vec::Vec<Self>> {
                    let __sel = resp.selector();
                    let __list = __sel.css(#css)?;
                    let mut __out = ::std::vec::Vec::new();
                    for __sub in __list.into_selectors() {
                        __out.push(<Self as ::rustscrapy_core::FromElement>::from_selector(&__sub, ::core::option::Option::Some(&resp.url))?);
                    }
                    ::core::result::Result::Ok(__out)
                }
            }
        }
    } else if let Some(xpath) = &container_opts.container_xpath {
        quote! {
            impl #impl_generics #struct_name #ty_generics #where_clause {
                /// Extracts every matching container element from `resp` via XPath into a `Vec<Self>`.
                pub fn extract_all(resp: &::rustscrapy_core::Response) -> ::rustscrapy_core::Result<::std::vec::Vec<Self>> {
                    let __sel = resp.selector();
                    let __list = __sel.xpath(#xpath)?;
                    let mut __out = ::std::vec::Vec::new();
                    for __sub in __list.into_selectors() {
                        __out.push(<Self as ::rustscrapy_core::FromElement>::from_selector(&__sub, ::core::option::Option::Some(&resp.url))?);
                    }
                    ::core::result::Result::Ok(__out)
                }
            }
        }
    } else if let Some(json) = &container_opts.container_json {
        quote! {
            impl #impl_generics #struct_name #ty_generics #where_clause {
                /// Extracts every matching container element from `resp` via JSONPath into a `Vec<Self>`.
                pub fn extract_all(resp: &::rustscrapy_core::Response) -> ::rustscrapy_core::Result<::std::vec::Vec<Self>> {
                    let __sel = resp.selector();
                    let __list = __sel.jsonpath(#json)?;
                    let mut __out = ::std::vec::Vec::new();
                    for __sub in __list.into_selectors() {
                        __out.push(<Self as ::rustscrapy_core::FromElement>::from_selector(&__sub, ::core::option::Option::Some(&resp.url))?);
                    }
                    ::core::result::Result::Ok(__out)
                }
            }
        }
    } else {
        quote! {}
    };

    Ok(quote! {
        impl #impl_generics ::rustscrapy_core::FromElement for #struct_name #ty_generics #where_clause {
            fn from_selector(
                sel: &::rustscrapy_core::Selector,
                base_url: ::core::option::Option<&::rustscrapy_core::url::Url>,
            ) -> ::rustscrapy_core::Result<Self> {
                ::core::result::Result::Ok(Self {
                    #(#field_inits,)*
                })
            }
        }

        impl #impl_generics ::rustscrapy_core::FromResponse for #struct_name #ty_generics #where_clause {
            fn from_response(resp: &::rustscrapy_core::Response) -> ::rustscrapy_core::Result<Self> {
                let __sel = resp.selector();
                <Self as ::rustscrapy_core::FromElement>::from_selector(&__sel, ::core::option::Option::Some(&resp.url))
            }
        }

        #extract_all_impl
    })
}

fn nested_list_expr(opts: &FieldOpts) -> syn::Result<TokenStream2> {
    if let Some(css) = &opts.css {
        Ok(quote!(sel.css(#css)?))
    } else if let Some(xpath) = &opts.xpath {
        Ok(quote!(sel.xpath(#xpath)?))
    } else if let Some(json) = &opts.json {
        Ok(quote!(sel.jsonpath(#json)?))
    } else {
        Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "#[scrape(nested)] requires one of css, xpath, or json",
        ))
    }
}
