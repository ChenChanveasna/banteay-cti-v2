/**
 * Numbered citations, shared by the two readable summaries on the search page: the case file's storyline
 * and the free-text storyline. A "[3]" after a sentence jumps to the entry numbered [3] in the Sources
 * section at the bottom; an entry carries the element id `refId(key)` so the jump can find it.
 */
import { Link as MuiLink, Tooltip, Typography } from '@mui/material'

/** Evidence ids a reader can follow to a numbered entry in the Sources section. */
export const CITABLE = /^(source|report|passage|news|link|hit):/
export const refId = (id: string) => `ref-${id.replace(/[^\w-]/g, '_')}`
export const jumpTo = (id: string) => document.getElementById(refId(id))?.scrollIntoView({ behavior: 'smooth', block: 'center' })

/** "[1][3]" after a sentence: each number jumps to its entry in the Sources section. */
export function Cites({ ids, nums, tag = '' }: { ids: string[]; nums: Map<string, number>; tag?: string }) {
  const shown = ids.filter((i) => nums.has(i)).sort((a, b) => nums.get(a)! - nums.get(b)!)
  return <>{shown.map((i) => <Tooltip key={i} title={`Jump to source ${tag}${nums.get(i)}`}>
    <MuiLink component="button" type="button" variant="caption" underline="hover" onClick={() => jumpTo(i)}
      sx={{ verticalAlign: 'baseline', ml: 0.5, fontWeight: 600 }}>[{tag}{nums.get(i)}]</MuiLink></Tooltip>)}</>
}

/** The number a source carries in the Sources section, when the story cites it. */
export const RefNo = ({ n, tag = '' }: { n?: number; tag?: string }) => (n ? <Typography component="span" variant="caption" color="primary"
  sx={{ fontWeight: 600, mr: 0.75 }}>[{tag}{n}]</Typography> : null)

